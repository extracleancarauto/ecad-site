/* ECAD admin session guard — used by dashboard, availability, invoice and
 * maintenance-enrollment (the pages that share the Supabase staff login).
 *
 * 1. Closing the window ends the login: the Supabase session is kept in
 *    sessionStorage (wiped when the tab/window closes) instead of localStorage.
 *    It still survives a normal refresh and in-tab navigation between the pages.
 * 2. 3 minutes with no mouse / keyboard / touch / scroll activity signs the user
 *    out and reloads the page back to the login screen. The last-activity time is
 *    kept in sessionStorage too, so it carries across the four pages and a
 *    restored/woken tab that has been idle too long is signed out on load.
 *
 * Usage on each page (before the page's own script):
 *   <script src="session-guard.js"></script>
 *   const db = createClient(SB_URL, SB_KEY, window.ECAD_AUTH);
 *   ...inside the DOMContentLoaded handler, first line:  await ecadSessionGuard(db);
 */
(function () {
  var IDLE_MS = 3 * 60 * 1000;   // 3 minutes
  var TICK_MS = 5000;
  var KEY = 'ecad_last_active';

  var store = null;
  try { store = window.sessionStorage; store.setItem('__ecad', '1'); store.removeItem('__ecad'); }
  catch (e) { store = null; }

  window.ECAD_AUTH = store ? { auth: { storage: store, persistSession: true, autoRefreshToken: true } } : {};

  // One-off cleanup: drop the old persistent (localStorage) Supabase login.
  try {
    for (var i = localStorage.length - 1; i >= 0; i--) {
      var k = localStorage.key(i);
      if (k && /^sb-.+-auth-token/.test(k)) localStorage.removeItem(k);
    }
  } catch (e) {}

  var client = null, hasSession = false, expiring = false, lastTouch = 0, mem = 0;

  function read() { try { return store ? (parseInt(store.getItem(KEY) || '0', 10) || 0) : mem; } catch (e) { return mem; } }
  function touch() {
    var n = Date.now();
    if (n - lastTouch < 1000) return;
    lastTouch = n; mem = n;
    try { if (store) store.setItem(KEY, String(n)); } catch (e) {}
  }
  function wipeLocalSession() {
    try {
      if (!store) return;
      for (var i = store.length - 1; i >= 0; i--) {
        var k = store.key(i);
        if (k && (k === KEY || /^sb-.+-auth-token/.test(k))) store.removeItem(k);
      }
    } catch (e) {}
  }

  async function check() {
    if (expiring || !hasSession || !client) return;
    if (Date.now() - Math.max(read(), mem) < IDLE_MS) return;
    expiring = true;
    try { await client.auth.signOut(); } catch (e) {}
    wipeLocalSession();
    location.reload();           // back to the login screen
  }

  ['mousemove', 'mousedown', 'keydown', 'touchstart', 'wheel', 'scroll', 'click'].forEach(function (ev) {
    document.addEventListener(ev, touch, { capture: true, passive: true });
  });
  document.addEventListener('visibilitychange', function () { if (!document.hidden) check(); });
  window.addEventListener('pageshow', check);
  setInterval(check, TICK_MS);

  window.ecadSessionGuard = async function (db) {
    if (client) return;
    client = db;
    try {
      var r = await db.auth.getSession();
      var s = r && r.data && r.data.session;
      hasSession = !!s;
      // A session restored after >3 min idle (or with no activity record) is not trusted.
      if (s && store && (read() === 0 || Date.now() - read() >= IDLE_MS)) {
        await db.auth.signOut();
        wipeLocalSession();
        hasSession = false;
      }
    } catch (e) {}
    db.auth.onAuthStateChange(function (ev, session) { hasSession = !!session; });
  };
})();
