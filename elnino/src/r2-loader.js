// R2 trigger for local PS5助手 host.
// PS5 WebKit maps the DualSense R2 button to keydown { key: "F8", code: "Unidentified" }
// (same detection used by Relapse-Exploit's createR2CancelGuard). Gamepad API
// buttons[7] is polled as a fallback.
(function () {
  let fired = false;
  let pollTimer = null;

  function trigger() {
    if (fired) return;
    fired = true;
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    window.removeEventListener('keydown', onKey, true);
    logger.info('[R2] pressed — asking Mac to send payloads in configured order…');
    fetch('/r2-trigger', { method: 'POST', cache: 'no-store' })
      .then(function (r) { logger.info('[R2] trigger acknowledged (HTTP ' + r.status + ')'); })
      .catch(function (e) { logger.error('[R2] trigger failed: ' + ((e && e.message) || String(e))); });
  }

  function onKey(event) {
    if (event.key === 'F8' && event.code === 'Unidentified') {
      event.preventDefault();
      trigger();
    }
  }

  window.startR2Loader = function () {
    window.addEventListener('keydown', onKey, true);
    if (navigator.getGamepads) {
      pollTimer = setInterval(function () {
        try {
          var pads = navigator.getGamepads();
          for (var i = 0; i < pads.length; i++) {
            var pad = pads[i];
            if (pad && pad.buttons && pad.buttons[7] && pad.buttons[7].pressed) {
              trigger();
              break;
            }
          }
        } catch (ignore) {}
      }, 100);
    }
  };
})();
