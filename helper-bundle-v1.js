'use strict';
/*
 * Helper v1 — Tes 1 akun (xalxelxal)
 *
 * File bundle saja. Dijalankan loader app di halaman yang diizinkan;
 * bridge disediakan loader sebagai global:
 *   __xalHelperBridge.call(method, params) -> Promise
 *
 * Aturan keras v1:
 * - Hanya aktif di dua hostname persis di ALLOWED_HOSTS, selain itu diam.
 * - Satu akun saja per jalan otomatis: tidak ada akun kedua, tidak ada
 *   rotasi, tidak pernah klik "Klaim semua".
 * - Tidak menyimpan / menampilkan URL, path, token, atau UUID apa pun.
 *   Balik ke halaman login hanya lewat history.back() sekali.
 * - Claim Now diklik paling banyak sekali (claimClicked disimpan ke
 *   state SEBELUM klik, jadi reload tidak mengklik lagi).
 * - Percobaan dicatat paling banyak sekali (recorded disimpan ke state
 *   SEBELUM network.recordAttempt, jadi reload tidak mencatat dobel).
 * - Selector berbasis teks terlihat; semua langkah punya timeout.
 */

/* ------------------------------------------------------------------ */
/* Fungsi murni (juga diekspor untuk harness Node)                     */
/* ------------------------------------------------------------------ */

var ALLOWED_HOSTS = ['a2e-login.xalxelxal.workers.dev', 'video.a2e.ai'];
var LOGIN_HOST = 'a2e-login.xalxelxal.workers.dev';
var VIDEO_HOST = 'video.a2e.ai';
var DAILY_BONUS_CREDITS = 30;
var MAX_ATTEMPTS_DEFAULT = 4;

function isAllowedHost(hostname) {
  return ALLOWED_HOSTS.indexOf(String(hostname || '')) !== -1;
}

function normalizeText(text) {
  return String(text == null ? '' : text).replace(/\s+/g, ' ').trim();
}

/* "1.248" / "1,248" / "1248" -> 1248 ; bukan angka -> null */
function parseGroupedInt(raw) {
  var s = String(raw == null ? '' : raw).trim();
  if (!/^[0-9][0-9.,]*$/.test(s)) return null;
  var digits = s.replace(/[.,]/g, '');
  if (!/^[0-9]+$/.test(digits)) return null;
  var n = parseInt(digits, 10);
  return Number.isFinite(n) ? n : null;
}

/*
 * parseCreditText(text) -> int | null
 * Menerima bentuk header ("🪙148", "🪙 1,248") dan bentuk ubin
 * ("148 kredit"). Teks tanpa pola kredit/koin -> null, supaya teks
 * lain di halaman tidak salah terbaca sebagai kredit.
 */
function parseCreditText(text) {
  var s = normalizeText(text);
  if (!s) return null;
  var coin = s.match(/🪙\s*([0-9][0-9.,]*)/);
  if (coin) return parseGroupedInt(coin[1]);
  var kredit = s.match(/([0-9][0-9.,]*)\s*kredit\b/i);
  if (kredit) return parseGroupedInt(kredit[1]);
  return null;
}

function hasCheckmark(text) {
  return /[✓✔]/.test(String(text == null ? '' : text));
}

/*
 * parseTileText(text) -> { account, credit, claimed } | null
 * Ubin akun: nama + "N kredit", sebagian bercentang ✓ (sudah klaim).
 * "Klaim semua" bukan ubin akun -> null.
 */
function parseTileText(text) {
  var raw = String(text == null ? '' : text);
  if (/klaim\s+semua/i.test(raw)) return null;
  var credit = parseCreditText(raw);
  if (credit == null) return null;
  if (!/[0-9][0-9.,]*\s*kredit\b/i.test(raw)) return null;
  var claimed = hasCheckmark(raw);
  var rest = raw
    .replace(/[✓✔]/g, ' ')
    .replace(/[0-9][0-9.,]*\s*kredit\b/i, ' ');
  var lines = rest
    .split(/\r?\n/)
    .map(normalizeText)
    .filter(function (line) { return line.length > 0; });
  var account = lines.length ? lines[0] : normalizeText(rest);
  if (!account) return null;
  return { account: account, credit: credit, claimed: claimed };
}

/*
 * pickFirstUnclaimed(tiles) -> { index, account, credit, claimed:false } | null
 * tiles: array string teks ubin, atau objek { text }, atau hasil parseTileText.
 * Ubin bercentang dan "Klaim semua" dilewati.
 */
function pickFirstUnclaimed(tiles) {
  if (!Array.isArray(tiles)) return null;
  for (var i = 0; i < tiles.length; i++) {
    var item = tiles[i];
    var parsed = null;
    if (typeof item === 'string') parsed = parseTileText(item);
    else if (item && typeof item.text === 'string') parsed = parseTileText(item.text);
    else if (item && typeof item.account === 'string' && typeof item.credit === 'number') {
      parsed = { account: item.account, credit: item.credit, claimed: !!item.claimed };
    }
    if (parsed && !parsed.claimed) {
      return { index: i, account: parsed.account, credit: parsed.credit, claimed: false };
    }
  }
  return null;
}

/*
 * classifyOutcome(input) -> 'success' | 'already_claimed' | 'mismatch' | 'unclear'
 * input: {
 *   stage: 'preclaim' | 'postclaim',
 *   creditBefore, creditAfter,       // int | null
 *   hasNextClaim,                    // teks "Next claim available" terlihat
 *   hasDailyBonus,                   // dialog Daily Bonus terlihat
 *   timedOut, error                  // boolean
 * }
 * - preclaim: kredit header != kredit ubin -> mismatch (jangan claim);
 *   teks klaim berikutnya sudah tampil -> already_claimed;
 *   tidak ada dialog / timeout -> unclear.
 * - postclaim: sukses bila teks klaim berikutnya tampil dan/atau kredit
 *   naik tepat +30, tanpa kontradiksi. Kredit berubah jumlah lain,
 *   error, atau timeout -> unclear.
 */
function classifyOutcome(input) {
  var o = input || {};
  var before = typeof o.creditBefore === 'number' ? o.creditBefore : null;
  var after = typeof o.creditAfter === 'number' ? o.creditAfter : null;
  var stage = o.stage === 'postclaim' ? 'postclaim' : 'preclaim';

  if (stage === 'preclaim') {
    if (before != null && after != null && after !== before) return 'mismatch';
    if (o.hasNextClaim) return 'already_claimed';
    return 'unclear';
  }

  /* postclaim */
  if (o.error) return 'unclear';
  if (before != null && after != null && after !== before &&
      after !== before + DAILY_BONUS_CREDITS) {
    return 'unclear';
  }
  if (o.hasNextClaim) return 'success';
  if (before != null && after === before + DAILY_BONUS_CREDITS) return 'success';
  return 'unclear';
}

var OUTCOME_LABELS = {
  success: 'Berhasil klaim (+30)',
  already_claimed: 'Sudah klaim sebelumnya',
  mismatch: 'Kredit header tidak cocok dengan ubin — tidak klaim',
  unclear: 'Tidak jelas — berhenti, tidak klik lagi',
  stopped: 'Dihentikan manual'
};

/* Anti catat dobel: hanya state tes yang belum recorded yang boleh dicatat. */
function shouldRecordAttempt(state) {
  return !!(state && state.mode === 'test1' && !state.recorded);
}

function markRecorded(state) {
  var next = {};
  var src = state || {};
  Object.keys(src).forEach(function (k) { next[k] = src[k]; });
  next.recorded = true;
  return next;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    ALLOWED_HOSTS: ALLOWED_HOSTS,
    LOGIN_HOST: LOGIN_HOST,
    VIDEO_HOST: VIDEO_HOST,
    DAILY_BONUS_CREDITS: DAILY_BONUS_CREDITS,
    isAllowedHost: isAllowedHost,
    parseCreditText: parseCreditText,
    parseTileText: parseTileText,
    hasCheckmark: hasCheckmark,
    pickFirstUnclaimed: pickFirstUnclaimed,
    classifyOutcome: classifyOutcome,
    OUTCOME_LABELS: OUTCOME_LABELS,
    shouldRecordAttempt: shouldRecordAttempt,
    markRecorded: markRecorded
  };
}

/* ------------------------------------------------------------------ */
/* Bagian browser — tidak jalan di Node, diam di domain lain           */
/* ------------------------------------------------------------------ */

var isBrowser = typeof window !== 'undefined' &&
  typeof document !== 'undefined' &&
  typeof location !== 'undefined';

if (isBrowser && isAllowedHost(location.hostname) && !window.__xalHelperV1Loaded) {
  window.__xalHelperV1Loaded = true;
  initHelper();
}

function initHelper() {
  var PANEL_ID = 'xal-helper-v1';
  var TIMEOUTS = {
    bridge: 15000,
    checkIp: 20000,
    headerCredit: 30000,
    dialog: 30000,
    claimResult: 90000,
    navigation: 10000,
    poll: 500
  };

  var isLoginPage = location.hostname === LOGIN_HOST;
  var running = false;       // satu alur otomatis dalam satu halaman
  var stopped = false;       // tombol Berhenti
  var claimClickedLocal = false;
  var lastStatus = null;
  var els = {};

  /* ---------------- panel ---------------- */

  function el(tag, text, style) {
    var node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (style) node.setAttribute('style', style);
    return node;
  }

  function buildPanel() {
    var panel = el('div', null,
      'position:fixed;right:12px;bottom:12px;z-index:2147483647;' +
      'width:min(320px,calc(100vw - 24px));box-sizing:border-box;' +
      'background:#14161a;color:#f2f3f5;border:1px solid #2c2f36;' +
      'border-radius:12px;padding:12px;font:13px/1.45 system-ui,sans-serif;' +
      'box-shadow:0 8px 28px rgba(0,0,0,.45)');
    panel.id = PANEL_ID;

    panel.appendChild(el('div', 'Helper v1 • Tes 1 akun',
      'font-weight:700;font-size:14px;margin-bottom:6px'));

    els.net = el('div', 'Jaringan: …', 'color:#c9ccd4;white-space:pre-line');
    panel.appendChild(els.net);

    els.result = el('div', '', 'margin-top:8px;white-space:pre-line;display:none;' +
      'background:#1d2026;border:1px solid #2c2f36;border-radius:8px;padding:8px');
    panel.appendChild(els.result);

    var row = el('div', null, 'display:flex;gap:8px;margin-top:10px');
    if (isLoginPage) {
      els.start = el('button', '▶ Tes 1 akun',
        'flex:1;background:#1f9d55;color:#fff;border:0;border-radius:8px;' +
        'padding:9px 10px;font-weight:700;cursor:pointer');
      els.start.addEventListener('click', function () { startTest(); });
      row.appendChild(els.start);
    }
    els.stop = el('button', 'Berhenti',
      'flex:1;background:#2c2f36;color:#f2f3f5;border:0;border-radius:8px;' +
      'padding:9px 10px;font-weight:700;cursor:pointer');
    els.stop.addEventListener('click', function () { requestStop(); });
    row.appendChild(els.stop);
    panel.appendChild(row);

    els.log = el('div', null,
      'margin-top:10px;max-height:150px;overflow:auto;color:#aeb3bf;' +
      'font-size:12px;white-space:pre-line');
    panel.appendChild(els.log);

    document.body.appendChild(panel);
    els.panel = panel;
  }

  function log(message) {
    /* Log singkat saja; jangan pernah log URL/path/token/UUID. */
    var time = new Date().toTimeString().slice(0, 8);
    var line = time + ' ' + message;
    if (els.log) {
      var lines = (els.log.textContent ? els.log.textContent.split('\n') : [])
        .concat([line]).slice(-30);
      els.log.textContent = lines.join('\n');
      els.log.scrollTop = els.log.scrollHeight;
    }
  }

  function showResult(lines) {
    if (!els.result) return;
    els.result.textContent = lines.join('\n');
    els.result.style.display = 'block';
  }

  function renderStatus(status) {
    if (!els.net) return;
    if (!status) {
      els.net.textContent = 'Jaringan: tidak terbaca';
      return;
    }
    lastStatus = status;
    var max = typeof status.maxAttempts === 'number'
      ? status.maxAttempts : MAX_ATTEMPTS_DEFAULT;
    var pool = '-';
    if (typeof status.poolIndex === 'number' && typeof status.poolTotal === 'number' &&
        status.poolTotal > 0) {
      /* poolIndex dari app sudah 1-based (v50). */
      var shown = status.poolIndex;
      pool = shown + '/' + status.poolTotal;
    }
    var attempts = typeof status.attempts === 'number' ? status.attempts : '-';
    var lines = [
      'Jaringan: ' + (status.enabled ? 'ON' : 'OFF') +
        (status.mode ? ' (' + status.mode + ')' : '') +
        ' • pool ' + pool +
        ' • percobaan ' + attempts + '/' + max,
      'IP: ' + (status.activeIp || '-')
    ];
    if (status.blocked) lines.push('Terblokir: ' + (status.blocker || 'ya'));
    els.net.textContent = lines.join('\n');
  }

  /* ---------------- bridge ---------------- */

  function bridge() {
    var b = window.__xalHelperBridge;
    return b && typeof b.call === 'function' ? b : null;
  }

  function callBridge(method, params, timeoutMs) {
    var b = bridge();
    if (!b) return Promise.reject(new Error('bridge tidak tersedia'));
    var limit = timeoutMs || TIMEOUTS.bridge;
    return Promise.race([
      Promise.resolve().then(function () { return b.call(method, params || {}); }),
      new Promise(function (_, reject) {
        setTimeout(function () {
          reject(new Error(method + ' timeout ' + Math.round(limit / 1000) + ' dtk'));
        }, limit);
      })
    ]);
  }

  function getState() {
    return callBridge('helper.getState', {}).then(function (res) {
      return (res && res.state) || {};
    });
  }

  function setState(state) {
    return callBridge('helper.setState', { state: state });
  }

  function refreshStatus() {
    return callBridge('network.status', {})
      .then(function (status) { renderStatus(status); return status; })
      .catch(function (err) {
        renderStatus(null);
        log('Status jaringan gagal dibaca: ' + err.message);
        return null;
      });
  }

  /* ---------------- DOM berbasis teks terlihat ---------------- */

  function isVisible(node) {
    if (!node || node === document.body) return true;
    var rect = node.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) return false;
    var style = window.getComputedStyle(node);
    return style.display !== 'none' && style.visibility !== 'hidden';
  }

  function inPanel(node) {
    return !!(els.panel && node && els.panel.contains(node));
  }

  function visibleText(node) {
    return normalizeText(node.innerText || node.textContent || '');
  }

  /*
   * Teks halaman terlihat di luar panel. Panel sengaja tidak memakai
   * frasa pemicu dialog/tombol persis, dan teks panel dibuang dari
   * hasil, supaya log sendiri tidak terbaca sebagai dialog.
   */
  function pageText() {
    var text = document.body ? (document.body.innerText || '') : '';
    if (els.panel && els.panel.innerText) {
      text = text.replace(els.panel.innerText, ' ');
    }
    return normalizeText(text);
  }

  function smallestMatching(predicate) {
    var all = document.body ? document.body.querySelectorAll('*') : [];
    var matches = [];
    for (var i = 0; i < all.length; i++) {
      var node = all[i];
      if (inPanel(node) || !isVisible(node)) continue;
      var text = visibleText(node);
      if (text && predicate(text, node)) matches.push(node);
    }
    /* Buang leluhur yang punya turunan ikut cocok: ambil yang terkecil. */
    return matches.filter(function (node) {
      return !matches.some(function (other) {
        return other !== node && node.contains(other);
      });
    });
  }

  /*
   * Centang ✓ bisa jadi elemen saudara di dalam ubin, bukan di dalam
   * elemen teks nama+kredit. Naik ke leluhur terdekat yang masih satu
   * ubin (tepat satu "N kredit", bukan Klaim semua) dan memuat centang.
   */
  function expandTileNode(node) {
    var current = node;
    for (var depth = 0; depth < 4 && current.parentElement; depth++) {
      var parent = current.parentElement;
      if (inPanel(parent) || parent === document.body) break;
      var text = visibleText(parent);
      var hits = text.match(/[0-9][0-9.,]*\s*kredit\b/gi);
      if (/klaim\s+semua/i.test(text) || !hits || hits.length !== 1 ||
          text.length > 160 || !parseTileText(text)) break;
      current = parent;
      if (hasCheckmark(text)) break;
    }
    return current;
  }

  /* Ubin akun di halaman login: teks "N kredit" tepat sekali, bukan Klaim semua. */
  function findTiles() {
    var nodes = smallestMatching(function (text) {
      if (/klaim\s+semua/i.test(text)) return false;
      var hits = text.match(/[0-9][0-9.,]*\s*kredit\b/gi);
      return !!hits && hits.length === 1 && text.length <= 120 &&
        !!parseTileText(text);
    });
    var seen = [];
    var tiles = [];
    nodes.forEach(function (node) {
      var expanded = expandTileNode(node);
      if (seen.indexOf(expanded) !== -1) return;
      seen.push(expanded);
      var text = visibleText(expanded);
      tiles.push({ node: expanded, text: text, parsed: parseTileText(text) });
    });
    return tiles;
  }

  /* Kredit header: elemen terkecil berisi pola koin + angka. */
  function readHeaderCredit() {
    var nodes = smallestMatching(function (text) {
      return text.length <= 40 && /🪙\s*[0-9]/.test(text);
    });
    for (var i = 0; i < nodes.length; i++) {
      var credit = parseCreditText(visibleText(nodes[i]));
      if (credit != null) return credit;
    }
    return null;
  }

  function findButtonByText(exact) {
    var nodes = smallestMatching(function (text) {
      return text === exact ||
        (text.indexOf(exact) !== -1 && text.length <= exact.length + 10);
    });
    if (!nodes.length) return null;
    /* Utamakan elemen yang memang bisa diklik dan tidak disabled. */
    for (var i = 0; i < nodes.length; i++) {
      var clickable = nodes[i].closest('button, a, [role="button"]') || nodes[i];
      if (inPanel(clickable)) continue;
      if (clickable.disabled || clickable.getAttribute('aria-disabled') === 'true') continue;
      return clickable;
    }
    return null;
  }

  function hasNextClaimText() {
    return /next claim available/i.test(pageText());
  }

  function hasDailyBonusText() {
    return /daily bonus/i.test(pageText());
  }

  function hasErrorText() {
    return /\b(error|failed|failure|gagal)\b|something went wrong/i.test(pageText());
  }

  /* ---------------- util alur ---------------- */

  function sleep(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms); });
  }

  function stoppedError() {
    var err = new Error('dihentikan');
    err.isStopped = true;
    return err;
  }

  /*
   * Tunggu sampai probe() mengembalikan nilai bukan null/undefined,
   * atau timeout. Berhenti manual membatalkan, kecuali ignoreStop
   * (verifikasi sesudah Claim Now terklik tetap harus selesai).
   */
  function waitFor(probe, timeoutMs, options) {
    var ignoreStop = !!(options && options.ignoreStop);
    var deadline = Date.now() + timeoutMs;
    function step() {
      if (stopped && !ignoreStop) return Promise.reject(stoppedError());
      var value;
      try { value = probe(); } catch (e) { value = null; }
      if (value != null) return Promise.resolve(value);
      if (Date.now() >= deadline) return Promise.resolve(null);
      return sleep(TIMEOUTS.poll).then(step);
    }
    return step();
  }

  function statusProblem(status) {
    if (!status) return 'status jaringan tidak terbaca';
    if (!status.enabled) return 'jaringan OFF';
    if (status.blocked) return 'jaringan terblokir' + (status.blocker ? ': ' + status.blocker : '');
    var max = typeof status.maxAttempts === 'number'
      ? status.maxAttempts : MAX_ATTEMPTS_DEFAULT;
    if (typeof status.attempts === 'number' && status.attempts >= max) {
      return 'percobaan sudah ' + status.attempts + '/' + max;
    }
    return null;
  }

  function attemptsText(status) {
    if (!status || typeof status.attempts !== 'number') return '-/' + MAX_ATTEMPTS_DEFAULT;
    var max = typeof status.maxAttempts === 'number'
      ? status.maxAttempts : MAX_ATTEMPTS_DEFAULT;
    return status.attempts + '/' + max;
  }

  function resultLines(state, status) {
    var before = state.creditBefore;
    var after = typeof state.creditAfter === 'number' ? state.creditAfter : null;
    return [
      'Akun: ' + (state.account || '-'),
      'Kredit: ' + (before == null ? '-' : before) + ' → ' + (after == null ? '?' : after),
      'Hasil: ' + (OUTCOME_LABELS[state.outcome] || state.outcome || '-'),
      'Percobaan: ' + attemptsText(status || lastStatus),
      'Berhenti — 1 akun saja.'
    ];
  }

  /* ---------------- catat percobaan sekali ---------------- */

  function recordAttemptOnce(state) {
    return getState().then(function (fresh) {
      var current = fresh && fresh.mode === 'test1' && fresh.ts === state.ts
        ? fresh : state;
      if (!shouldRecordAttempt(current)) {
        log('Percobaan sudah tercatat — tidak dicatat dobel.');
        return refreshStatus();
      }
      var marked = markRecorded(current);
      marked.phase = 'done';
      marked.outcome = state.outcome;
      marked.creditAfter = state.creditAfter;
      marked.finishedTs = Date.now();
      /* Tandai recorded DULU: reload di tengah jalan tidak mencatat dobel.
         Bila setState gagal, jangan panggil recordAttempt sama sekali. */
      return setState(marked).then(function () {
        return callBridge('network.recordAttempt', {})
          .then(function (status) {
            renderStatus(status);
            log('Percobaan tercatat: ' + attemptsText(status) + '.');
            return status;
          })
          .catch(function (err) {
            /* Tetap recorded=true: hasil panggilan tidak pasti, anti dobel
               lebih penting daripada mengulang catat. */
            log('Catat percobaan gagal (' + err.message + ') — tidak diulang.');
            return refreshStatus();
          });
      }).catch(function (err) {
        log('Simpan state recorded gagal (' + err.message + ') — percobaan tidak dicatat.');
        return refreshStatus();
      });
    }).catch(function (err) {
      log('Baca state gagal (' + err.message + ') — percobaan tidak dicatat.');
      return refreshStatus();
    });
  }

  /* ---------------- selesai ---------------- */

  function finish(state) {
    return recordAttemptOnce(state).then(function (status) {
      return getState().catch(function () { return state; }).then(function (fresh) {
        var done = fresh && fresh.mode === 'test1' ? fresh : state;
        done.outcome = state.outcome;
        if (typeof state.creditAfter === 'number') done.creditAfter = state.creditAfter;
        showResult(resultLines(done, status));
        log('Selesai: ' + (OUTCOME_LABELS[done.outcome] || done.outcome) + '.');
        if (isLoginPage || done.returned) return null;
        /* Balik sekali via history.back() supaya URL sensitif halaman
           login tidak perlu disimpan di mana pun. */
        done.returned = true;
        return setState(done).then(function () {
          log('Balik ke halaman login…');
          return sleep(600).then(function () { window.history.back(); });
        }).catch(function (err) {
          log('Simpan state returned gagal (' + err.message + ') — hasil tampil di sini.');
          return null;
        });
      });
    });
  }

  function finishWith(state, outcome, creditAfter) {
    state.outcome = outcome;
    state.creditAfter = creditAfter;
    return finish(state);
  }

  /* ---------------- tombol Berhenti ---------------- */

  function requestStop() {
    if (claimClickedLocal) {
      stopped = true;
      log('Berhenti diminta — klaim sudah terklik, tetap tunggu verifikasi + catat.');
      return;
    }
    stopped = true;
    log('Berhenti — langkah berikutnya tidak dijalankan.');
    if (!running) return;
    /* Simpan phase stopped supaya reload tidak melanjutkan sendiri.
       State yang sudah done/recorded tidak diubah. */
    getState().then(function (state) {
      if (state && state.mode === 'test1' && !state.recorded &&
          (state.phase === 'started' || state.phase === 'claiming') &&
          !state.claimClicked) {
        state.phase = 'stopped';
        state.outcome = 'stopped';
        return setState(state);
      }
      return null;
    }).catch(function () { return null; });
  }

  /* ---------------- mulai di halaman login ---------------- */

  function startTest() {
    if (running) { log('Sudah berjalan — tidak mulai dobel.'); return; }
    if (!isLoginPage) { log('Tombol tes hanya di halaman login.'); return; }
    running = true;
    stopped = false;
    claimClickedLocal = false;
    if (els.start) els.start.disabled = true;
    log('Mulai tes 1 akun…');

    var chain = callBridge('helper.version', { minVersion: 1 })
      .then(function (info) {
        log('Bridge v' + (info && info.bridgeVersion) +
          ', app ' + ((info && info.appVersion) || '-'));
        return getState();
      })
      .then(function (state) {
        if (state && state.mode === 'test1' &&
            (state.phase === 'started' || state.phase === 'claiming')) {
          throw new Error('masih ada tes aktif untuk ' + (state.account || 'akun sebelumnya') +
            ' — tidak klik ubin lagi');
        }
        return callBridge('network.status', {});
      })
      .then(function (status) {
        renderStatus(status);
        var problem = statusProblem(status);
        if (problem) throw new Error(problem + ' — berhenti, tidak klik apa pun');
        log('Pra-syarat ok, cek IP…');
        return callBridge('network.checkIp', {}, TIMEOUTS.checkIp);
      })
      .then(function (status) {
        renderStatus(status);
        var problem = statusProblem(status);
        if (problem) throw new Error(problem + ' — berhenti, tidak klik apa pun');
        log('IP ok: ' + (status.activeIp || '-') +
          ', percobaan ' + attemptsText(status) + '.');
        if (stopped) throw stoppedError();

        var tiles = findTiles();
        var pick = pickFirstUnclaimed(tiles.map(function (t) { return t.text; }));
        if (!pick) {
          throw new Error('tidak ada ubin tanpa centang — berhenti, tidak klik apa pun');
        }
        var tile = tiles[pick.index];
        var state = {
          mode: 'test1',
          account: pick.account,
          creditBefore: pick.credit,
          phase: 'started',
          claimClicked: false,
          recorded: false,
          ts: Date.now()
        };
        log('Ubin pertama tanpa centang: ' + pick.account +
          ', kredit awal ' + pick.credit + '.');
        /* Simpan state SEBELUM klik ubin; gagal simpan = tidak klik. */
        return setState(state).then(function () {
          if (stopped) throw stoppedError();
          var target = tile.node.closest('button, a, [role="button"]') || tile.node;
          if (target.scrollIntoView) target.scrollIntoView({ block: 'center' });
          log('Klik ubin sekali…');
          target.click();
          return waitFor(function () { return null; }, TIMEOUTS.navigation)
            .then(function () {
              log('Masih di halaman login — tidak klik ubin lagi. ' +
                'Bila halaman akun terbuka, tes lanjut otomatis di sana.');
            });
        });
      });

    chain.catch(function (err) {
      if (err && err.isStopped) log('Dihentikan sebelum klik berikutnya.');
      else log('Berhenti: ' + err.message);
    }).then(function () {
      running = false;
      if (els.start) els.start.disabled = false;
    });
  }

  /* ---------------- lanjut di halaman akun ---------------- */

  function resumeOnVideoPage(state) {
    if (running) return;
    running = true;
    stopped = false;
    claimClickedLocal = !!state.claimClicked;
    log('Lanjut tes: ' + (state.account || '-') +
      ', kredit awal ' + state.creditBefore + '.');

    var creditAfter = null;

    var chain = waitFor(readHeaderCredit, TIMEOUTS.headerCredit, {
      ignoreStop: claimClickedLocal
    }).then(function (headerCredit) {
      creditAfter = headerCredit;
      if (headerCredit == null) {
        if ((state.phase === 'claiming' || state.claimClicked) && hasNextClaimText()) {
          log('Kredit header tidak terbaca, tapi teks klaim berikutnya tampil.');
          return finishWith(state, 'success', null);
        }
        log('Kredit header tidak terbaca dalam 30 dtk.');
        return finishWith(state, 'unclear', null);
      }
      log('Kredit header: ' + headerCredit + '.');

      if (state.phase === 'claiming' || state.claimClicked) {
        /* Reload sesudah klik klaim: jangan klik lagi, langsung verifikasi. */
        log('Klaim sudah terklik sebelumnya — tidak klik lagi, verifikasi saja.');
        return verifyClaim(state, headerCredit);
      }

      if (headerCredit !== state.creditBefore) {
        var outcome = classifyOutcome({
          stage: 'preclaim',
          creditBefore: state.creditBefore,
          creditAfter: headerCredit
        });
        log('Kredit header beda dari ubin — tidak klaim.');
        return finishWith(state, outcome, headerCredit);
      }
      return waitDialogThenClaim(state);
    });

    chain.catch(function (err) {
      if (err && err.isStopped) {
        log('Dihentikan — klaim tidak diklik.');
        showResult([
          'Akun: ' + (state.account || '-'),
          'Hasil: ' + OUTCOME_LABELS.stopped,
          'Berhenti — 1 akun saja.'
        ]);
      } else {
        log('Berhenti: ' + err.message);
      }
    }).then(function () { running = false; });
  }

  function waitDialogThenClaim(state) {
    log('Tunggu dialog bonus (maks 30 dtk)…');
    return waitFor(function () {
      var headerCredit = readHeaderCredit();
      if (headerCredit != null && headerCredit !== state.creditBefore) {
        return { kind: 'mismatch', creditAfter: headerCredit };
      }
      if (hasNextClaimText()) {
        return { kind: 'already', creditAfter: headerCredit };
      }
      var button = findButtonByText('Claim Now');
      if (button) return { kind: 'claim', button: button, creditAfter: headerCredit };
      return null;
    }, TIMEOUTS.dialog).then(function (found) {
      if (!found) {
        log('Dialog bonus tidak muncul dalam 30 dtk.');
        return finishWith(state, classifyOutcome({
          stage: 'preclaim',
          creditBefore: state.creditBefore,
          creditAfter: readHeaderCredit(),
          hasDailyBonus: hasDailyBonusText(),
          timedOut: true
        }), readHeaderCredit());
      }
      if (found.kind === 'mismatch') {
        log('Kredit berubah sebelum klaim — tidak klaim.');
        return finishWith(state, 'mismatch', found.creditAfter);
      }
      if (found.kind === 'already') {
        log('Sudah ada teks klaim berikutnya — akun ini sudah klaim.');
        return finishWith(state, classifyOutcome({
          stage: 'preclaim',
          creditBefore: state.creditBefore,
          creditAfter: found.creditAfter,
          hasNextClaim: true
        }), found.creditAfter);
      }

      /* Simpan phase claiming + claimClicked SEBELUM klik; gagal simpan
         berarti tidak klik, supaya reload tidak bisa klik dobel. */
      state.phase = 'claiming';
      state.claimClicked = true;
      state.claimTs = Date.now();
      return setState(state).then(function () {
        if (stopped) {
          /* Berhenti ditekan sebelum klik: batalkan tanda klik di state. */
          state.phase = 'stopped';
          state.claimClicked = false;
          state.outcome = 'stopped';
          return setState(state).catch(function () { return null; })
            .then(function () { throw stoppedError(); });
        }
        claimClickedLocal = true;
        log('Klik tombol klaim sekali, tunggu hasil (maks 90 dtk)…');
        found.button.click();
        return verifyClaim(state, readHeaderCredit());
      }).catch(function (err) {
        if (err && err.isStopped) throw err;
        log('Simpan state claiming gagal (' + err.message + ') — klaim tidak diklik.');
        return finishWith(state, 'unclear', readHeaderCredit());
      });
    });
  }

  function verifyClaim(state, initialCredit) {
    var lastCredit = typeof initialCredit === 'number' ? initialCredit : null;
    return waitFor(function () {
      var headerCredit = readHeaderCredit();
      if (headerCredit != null) lastCredit = headerCredit;
      var nextClaim = hasNextClaimText();
      var error = hasErrorText();
      var changedOther = headerCredit != null &&
        headerCredit !== state.creditBefore &&
        headerCredit !== state.creditBefore + DAILY_BONUS_CREDITS;
      if (error || changedOther) {
        return { creditAfter: lastCredit, hasNextClaim: nextClaim, error: error };
      }
      if (nextClaim ||
          headerCredit === state.creditBefore + DAILY_BONUS_CREDITS) {
        return { creditAfter: lastCredit, hasNextClaim: nextClaim, error: false };
      }
      return null;
    }, TIMEOUTS.claimResult, { ignoreStop: true }).then(function (found) {
      var timedOut = !found;
      var creditAfter = found ? found.creditAfter : (readHeaderCredit() || lastCredit);
      var outcome = classifyOutcome({
        stage: 'postclaim',
        creditBefore: state.creditBefore,
        creditAfter: creditAfter,
        hasNextClaim: found ? found.hasNextClaim : hasNextClaimText(),
        error: found ? found.error : hasErrorText(),
        timedOut: timedOut
      });
      if (timedOut) log('Verifikasi klaim timeout 90 dtk.');
      else log('Hasil verifikasi: ' + (OUTCOME_LABELS[outcome] || outcome) + '.');
      return finishWith(state, outcome, creditAfter);
    });
  }

  /* ---------------- awal ---------------- */

  function boot() {
    if (!document.body) {
      document.addEventListener('DOMContentLoaded', boot);
      return;
    }
    if (document.getElementById(PANEL_ID)) return;
    buildPanel();
    log(isLoginPage ? 'Di halaman login.' : 'Di halaman akun.');

    if (!bridge()) {
      renderStatus(null);
      log('Bridge tidak tersedia — tidak klik apa pun.');
      return;
    }

    callBridge('helper.version', { minVersion: 1 })
      .then(function (info) {
        log('Bridge v' + (info && info.bridgeVersion) +
          ', app ' + ((info && info.appVersion) || '-'));
      })
      .catch(function (err) { log('Cek versi bridge gagal: ' + err.message); });

    refreshStatus().then(function () { return getState(); })
      .then(function (state) {
        if (!state || state.mode !== 'test1') {
          if (!isLoginPage) log('Tidak ada tes aktif — tidak klik apa pun.');
          return;
        }
        if (state.phase === 'started' || state.phase === 'claiming') {
          if (!isLoginPage) resumeOnVideoPage(state);
          else log('Tes aktif untuk ' + (state.account || '-') +
            ' — menunggu halaman akun, tidak klik ubin lagi.');
          return;
        }
        if (state.phase === 'done') {
          showResult(resultLines(state, lastStatus));
          if (!isLoginPage && !state.returned) {
            /* Reload tepat sebelum balik: selesaikan baliknya sekali. */
            state.returned = true;
            setState(state).then(function () {
              log('Balik ke halaman login…');
              return sleep(600).then(function () { window.history.back(); });
            }).catch(function () {
              log('Hasil tampil di sini.');
            });
          } else if (!isLoginPage) {
            log('Hasil tampil di sini.');
          }
          return;
        }
        if (state.phase === 'stopped') {
          log('Tes sebelumnya dihentikan manual.');
        }
      })
      .catch(function (err) {
        log('Baca state awal gagal: ' + err.message);
      });
  }

  boot();
}
