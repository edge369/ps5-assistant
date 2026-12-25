//#region Errors
window.onerror = function (message, source, line, column, error) {
  let msg = message;

  if (error && error.stack) {
    msg += `\n${error.stack}`;
  } else {
    msg += `\n@${source}:${line}:${column}`;
  }

  logger.error(msg);
  return true;
};

window.onunhandledrejection = function (event) {
  const err = event.reason;

  let msg = err && err.message ? err.message : String(err);

  if (err && err.stack) {
    msg += `\n${err.stack}`;
  }

  logger.error(msg);
};
//#endregion

//#region Loader
const LOAD_TIMEOUT_MS = 15000;
const CACHE_TAG = String(Date.now());

// Base URL for the rest of the src/ chain. Derived from where main.js itself
// was loaded from, so if index.html fell back to the GitHub Pages copy of
// main.js, its dependencies are pulled from the same origin rather than from
// the (possibly broken) host the page is served on.
const CHAIN_BASE = (function () {
  const self = document.currentScript && document.currentScript.src;
  // Strip the trailing "src/main.js" (and any query string) to get the root
  // that contains the src/ directory.
  const m = self && self.match(/^(.*\/)src\/main\.js(?:\?.*)?$/);
  return m ? m[1] : '';
})();

function load_script(src) {
  if (CHAIN_BASE && src.indexOf('://') === -1) {
    src = CHAIN_BASE + src;
  }
  const MAX_TRIES = 3;
  return new Promise((resolve, reject) => {
    let attempt = 0;

    function try_load() {
      attempt++;
      const script = document.createElement('script');
      const timer = setTimeout(() => {
        cleanup();
        fail(`Timeout loading script: ${src} (attempt ${attempt}/${MAX_TRIES})`);
      }, LOAD_TIMEOUT_MS);

      function cleanup() {
        clearTimeout(timer);
        script.onload = null;
        script.onerror = null;
        script.remove();
      }

      function fail(message) {
        // Report the failing script to the local host log before retrying/rejecting.
        try {
          if (typeof beacon === 'function') {
            beacon('SCRIPT-FAIL', `${src} attempt=${attempt}/${MAX_TRIES}`);
            flush_beacons();
          }
        } catch (ignore) {}
        if (attempt < MAX_TRIES) {
          setTimeout(try_load, 350 * attempt);
          return;
        }
        reject(new Error(message));
      }

      script.src = src.includes('?') ? src : `${src}?v=${CACHE_TAG}${attempt > 1 ? '-' + attempt : ''}`;
      script.onload = () => {
        cleanup();
        resolve();
      };
      script.onerror = () => {
        cleanup();
        fail(`Failed to load script: ${src} (attempt ${attempt}/${MAX_TRIES})`);
      };

      document.head.appendChild(script);
    }

    try_load();
  });
}
//#endregion

//#region Bootstrap
async function main() {
  await load_script('src/core.js');
  logger.init();

  // Safe mode: if src/safemode.flag exists on the host, skip the exploit chain
  // and just report connectivity, to isolate network issues from chain crashes.
  try {
    const r = await fetch((CHAIN_BASE || '') + 'src/safemode.flag?t=' + Date.now(), { cache: 'no-store' });
    if (r.ok) {
      logger.info('SAFE MODE: chain skipped (host flag present).');
      set_status('Safe mode — host reachable');
      const el = document.getElementById('success-banner');
      if (el) {
        el.innerHTML = 'Safe mode: page served by host — exploit chain skipped.';
        el.hidden = false;
      }
      return;
    }
  } catch (ignore) {}

  // Local deployment: route probes/beacons to this host's /beacon/* endpoint so
  // the Mac log records every chain milestone and the final verdict.
  window.PROBE_SEND = true;

  version.init();

  await load_script('src/firmware/supported.js');

  if (version.console !== 5) throw new Error(`Unsupported console ${version.console}`);

  // Autodetect firmware, show it under the brand, and gate on the supported list.
  const fw_supported =
    typeof SUPPORTED_FIRMWARES !== 'undefined' && SUPPORTED_FIRMWARES.indexOf(FW_VERSION) !== -1;
  show_firmware(FW_VERSION, fw_supported);

  if (!fw_supported) {
    const list =
      typeof SUPPORTED_FIRMWARES !== 'undefined' ? SUPPORTED_FIRMWARES.join(', ') : '(none)';
    logger.info(`Firmware ${FW_VERSION} is not supported by ElNino.`);
    logger.info(`Supported firmwares: ${list}.`);
    set_status('Unsupported firmware');
    return;
  }

  logger.info(`Detected PS5 firmware ${FW_VERSION} — supported.`);

  // Local deployment: cap rapid consecutive attempts. Each failed chain run
  // leaves corrupted FontFace carriers / heap behind in the PS5 browser
  // process; the browser reloads the page on crash, so the loop would keep
  // allocating until the console shows the system "not enough free memory"
  // dialog. Two rapid runs per boot are allowed; after that stop and ask for
  // a full restart (a pause of >25s, e.g. rebooting, resets the counter).
  const attempts = read_attempts();
  if (attempts.n >= MAX_RAPID_ATTEMPTS) {
    logger.error(
      `Chain failed ${attempts.n} times in a row — retries paused to avoid "system out of memory". Fully restart your PS5, then reopen the User's Guide.`,
    );
    set_status('Paused — restart PS5');
    const rb = document.getElementById('restart-banner');
    if (rb) {
      rb.innerHTML =
        '&#9888; Chain failed ' +
        attempts.n +
        ' times &mdash; retries paused to avoid running out of memory. <strong>Fully restart your PS5</strong>, then reopen this page.';
      rb.hidden = false;
    }
    return;
  }
  record_attempt(attempts);

  await load_script(`src/firmware/offsets/${FW_VERSION}.js`);
  if (typeof OFFSETS === 'undefined' || OFFSETS.firmware !== FW_VERSION) {
    throw new Error(`Offsets do not match firmware ${FW_VERSION}`);
  }
  if (OFFSETS.calibrated === false) {
    logger.info(`offsets: placeholder values for ${FW_VERSION}`);
  }
  await load_script(`src/firmware/calibration/${FW_VERSION}.js`);
  if (typeof GEOMETRY === 'undefined' || GEOMETRY.firmware !== FW_VERSION) {
    throw new Error(`Calibration does not match firmware ${FW_VERSION}`);
  }
  if (!GEOMETRY.calibrated) {
    logger.info(`geometry: placeholder values for ${FW_VERSION}`);
  }
  await load_script('src/firmware/impl.js');
  await load_script('src/webkit/arw.js');
  // PS5 User's Guide browser has a read-only address bar, so default to the
  // original (diagnostic) bootstrap for reliable 14.42 placeholder calibration;
  // add ?fast=1 to opt into the fast path.
  const bootScript = /(?:\?|&)(?:full|debug|slow)=1\b/.test(window.location.search)
 ? 'src/native/boot.original.js'
 : 'src/native/boot.fast.js';
 await load_script(bootScript);
  await load_script('src/native/rop.js');
  await load_script('src/native/call.js');
  await load_script('src/native/arena.js');
  await load_script('src/userland.js');
  await load_script('src/webkit/fontranges-entry.js');

  const result = await fontranges_main();

  if (!result.ok) {
    logger.error(`verdict: ${result.verdict}`);
    return;
  }

  reset_attempts();
  show_success();
  logger.info(`pid = ${result.verdict}`);

  // Chain is done and elfldr is up on 127.0.0.1:9021.
  // Wait for the controller's R2 press, then let the local host send payloads
  // in the order configured in the macOS app.
  try {
    await load_script('src/r2-loader.js');
    logger.info('');
    logger.info('=== Jailbreak complete — press R2 on the controller to send payloads ===');
    if (typeof window.startR2Loader === 'function') window.startR2Loader();
  } catch (e) {
    logger.error(`r2 loader: ${(e && e.message) || e}`);
  }
}
//#endregion

//#region Attempt cap
const ATTEMPT_KEY = 'elnino_attempts_v1';
const NAME_PREFIX = 'elnino_attempts:';
const MAX_RAPID_ATTEMPTS = 2;
const RAPID_GAP_MS = 25000;

function read_attempts() {
  let best = { n: 0, at: 0 };
  try {
    const raw = JSON.parse(localStorage.getItem(ATTEMPT_KEY) || '{}');
    if (raw.at && Date.now() - raw.at <= RAPID_GAP_MS && (raw.n || 0) > best.n) best = raw;
  } catch (e) {}
  try {
    const raw = JSON.parse(sessionStorage.getItem(ATTEMPT_KEY) || '{}');
    if (raw.at && Date.now() - raw.at <= RAPID_GAP_MS && (raw.n || 0) > best.n) best = raw;
  } catch (e) {}
  try {
    if (typeof window.name === 'string' && window.name.indexOf(NAME_PREFIX) === 0) {
      const raw = JSON.parse(window.name.slice(NAME_PREFIX.length));
      if (raw.at && Date.now() - raw.at <= RAPID_GAP_MS && (raw.n || 0) > best.n) best = raw;
    }
  } catch (e) {}
  return best;
}

function record_attempt(prior) {
  const st = JSON.stringify({ n: prior.n + 1, at: Date.now() });
  try {
    localStorage.setItem(ATTEMPT_KEY, st);
  } catch (e) {}
  try {
    sessionStorage.setItem(ATTEMPT_KEY, st);
  } catch (e) {}
  try {
    window.name = NAME_PREFIX + st;
  } catch (e) {}
}

function reset_attempts() {
  try {
    localStorage.removeItem(ATTEMPT_KEY);
  } catch (e) {}
  try {
    sessionStorage.removeItem(ATTEMPT_KEY);
  } catch (e) {}
  try {
    if (typeof window.name === 'string' && window.name.indexOf(NAME_PREFIX) === 0) window.name = '';
  } catch (e) {}
}
//#endregion

//#region Firmware UI
// Shows the autodetected firmware under the brand line and colours it by support.
function show_firmware(fw, supported) {
  try {
    const el = document.getElementById('fw-detect');
    if (!el) return;
    el.textContent = `PS5 firmware ${fw} — ${supported ? 'supported' : 'not supported'}`;
    el.classList.remove('fw-ok', 'fw-bad');
    el.classList.add(supported ? 'fw-ok' : 'fw-bad');
    el.hidden = false;
  } catch (ignore) {}
}

// Updates the console status pill (e.g. "Ready" -> "Unsupported firmware").
function set_status(text) {
  try {
    const t = document.getElementById('status-text');
    if (t) t.textContent = text;
  } catch (ignore) {}
}

// Shown once when the chain succeeds: a success banner at the bottom (the green
// twin of the red restart banner) telling the user the jailbreak is done.
function show_success() {
  try {
    const el = document.getElementById('success-banner');
    if (el) {
      el.innerHTML =
        '\uD83C\uDFC4 <strong>Jailbreak complete!</strong> ElNino rode the wave all the way in &mdash; your PS5 is yours now. Go have some fun. \uD83E\uDD19';
      el.hidden = false;
    }
    set_status('Jailbroken');
  } catch (ignore) {}
}
//#endregion

main().catch((error) => logger.error(((error && error.message) || String(error)) + ' | ' + ((error && error.stack) || '')));
