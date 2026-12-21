'use strict';
/*
 * Helper v9 — Klaim semua + Lolos Full + Tanpa VLESS, mesin API (xalxelxal)
 *
 * File bundle saja. Dijalankan loader app di domain yang diizinkan;
 * bridge disediakan loader/background sebagai global:
 *   __xalHelperBridge.call(method, params) -> Promise
 *
 * Mesin klaim dari bookmark lama yang terbukti (spesifikasi
 * helper-a2e-v2-dari-bookmark): tidak klik ubin, tidak tunggu
 * dialog. Di origin video.a2e.ai:
 *   1. precheck POST /api/v1/currentUser (Bearer JWT akun);
 *      checkInTime sudah hari ini (UTC) = sudah diklaim, lewati
 *      TANPA memakai kuota klaim.
 *   2. token Turnstile BARU untuk tiap submit; widget TERLIHAT
 *      di panel (v8) supaya tantangan interaktif Cloudflare
 *      bisa di-tap xel — v7 invisible membuat token timeout
 *      60 dtk berulang di IP yang ditandai (tes HP 2026-12-21).
 *      Timeout token 30 dtk, retry sekali per akun tetap.
 *   3. POST /api/v1/user/checkIn; code 0 diverifikasi ulang
 *      lewat currentUser (checkInTime hari ini) sebelum sukses.
 * Aturan keras tahap ini (Tes 1 akun v4 + Tes 4/rotasi v5
 * sudah lulus di HP persis rencana):
 * - Mode Klaim semua: seluruh antrean pending dijalankan sampai
 *   habis, rotasi VLESS tiap percobaan IP mencapai 4/4 dengan
 *   bukti IP berubah + belum terpakai, tanpa batas submit atau
 *   rotasi selain antrean dan pool.
 * - Mode Lolos Full (v7): seluruh antrean pending disubmit
 *   berurutan di IP aktif yang sama, tanpa peduli attempts
 *   4/4 dan tanpa rotasi sama sekali (bukti HP: IP yang sama
 *   lolos 4+4 akun, limit 4/IP tidak ditegakkan ketat).
 *   recordAttempt tidak dipanggil melewati batas 4/4; submit
 *   run ini dihitung lokal, guard anti-dobel tetap persisten.
 *   Pesan limit IP/429 = akun ditandai limit, run BERHENTI dan
 *   lapor sisa pending; tidak retry IP sama, tidak rotasi
 *   otomatis — xel yang memutuskan ganti mode/VLESS manual.
 *   VLESS tetap wajib ON (fail-closed).
 * - Mode Tanpa VLESS (v9, perintah xel 2026-12-21): seluruh
 *   antrean pending disubmit berurutan lewat koneksi langsung
 *   (IP asli HP), tanpa syarat saklar VLESS ON dan tanpa
 *   rotasi. Saklar harus OFF — kalau ON traffic tetap lewat
 *   VLESS, jadi run menolak dan menyuruh matikan dulu supaya
 *   label "IP asli" tidak bohong. network.checkIp dan
 *   network.recordAttempt TIDAK dipanggil (bridge menolak
 *   keduanya saat OFF); kunci IP antrean = 'direct', bukan IP
 *   VLESS lama yang basi. Limit/429 = akun ditandai limit,
 *   run BERHENTI lapor sisa pending, tidak retry IP sama.
 *   Mode Klaim semua/Lolos Full tidak berubah, tetap
 *   fail-closed wajib VLESS ON.
 * - Rotasi gagal / IP sama / IP lama / pool habis = berhenti
 *   fail-closed, tidak klaim di IP yang tidak terbukti; sisa
 *   pending dilaporkan persis, tidak wrap ke IP lama.
 * - Antrean limit/token_failed dilayani sesudah rotasi sebelum
 *   akun pending yang belum dicoba; bila hanya antrean itu yang
 *   tersisa di IP ini, rotasi dilakukan untuk melayani mereka.
 * - Tombol Berhenti: submit yang sudah terkirim tetap dicatat +
 *   diverifikasi, langkah berikutnya tidak jalan, guard tidak
 *   ditinggal menggantung.
 * - Setiap submit checkIn makan kuota 4/IP: sukses, already,
 *   limit, gagal, kedaluwarsa sesudah submit semuanya dihitung.
 *   Hitungan dicatat lewat bridge SEBELUM submit dikirim (sesudah
 *   token didapat), jadi crash/reload tidak bisa submit tanpa
 *   hitungan dan tidak mencatat dobel.
 * - Limit IP = antre pending untuk IP berikutnya, tidak retry di
 *   IP yang sama. Token gagal: maks 1 retry per akun per IP,
 *   3 kegagalan token berturut-turut menghentikan run.
 * - 401/403/non-JSON = JWT perlu login ulang, tanpa loop retry.
 *   429/pesan limit = limit IP. Hasil tidak jelas = unclear,
 *   berhenti untuk dicek, tidak dianggap sukses.
 * - Antrean/status persisten di state app (per tanggal reset UTC;
 *   reset 08.00 WITA = 00.00 UTC). Reload di tengah submit =
 *   unclear, tidak submit ulang.
 * - JWT hanya hidup di memori untuk header Authorization; tidak
 *   pernah masuk log, state, panel, atau diagnostik. Log hanya
 *   nama depan email tersamar.
 * - v4/v5: token Turnstile diambil dari dunia halaman
 *   (window.wrappedJSObject.turnstile). Bundle jalan di isolated
 *   world content script; script Turnstile yang di-append ke head
 *   dieksekusi di page world, jadi window.turnstile dari sisi
 *   bundle kosong (bukti HP v3: "window.turnstile is undefined",
 *   submit 0, kuota aman). Tanpa inline script, jadi tidak
 *   tergantung CSP halaman. Callback di-cloneInto ke page world
 *   dan token juga dipoll lewat getResponse sebagai jalur utama.
 */

var ALLOWED_HOSTS = ['a2e-login.xalxelxal.workers.dev', 'video.a2e.ai'];
var LOGIN_HOST = 'a2e-login.xalxelxal.workers.dev';
var VIDEO_HOST = 'video.a2e.ai';
var API_BASE = 'https://video.a2e.ai/api/v1';
var TURNSTILE_SITEKEY = '0x4AAAAAACOVjD3EfaKPPEGH';
var MAX_ATTEMPTS_DEFAULT = 4;
var SUBMIT_GAP_MS = 3000;
var TURNSTILE_SIZE = 'flexible';
var TURNSTILE_TIMEOUT_MS = 30000;

function isAllowedHost(hostname) {
  return ALLOWED_HOSTS.indexOf(String(hostname || '')) !== -1;
}

function normalizeText(text) {
  return String(text == null ? '' : text).replace(/\s+/g, ' ').trim();
}

/* Nama depan email tersamar untuk log/panel: "ab***". */
function maskName(email) {
  var local = String(email == null ? '' : email).split('@')[0].trim();
  if (!local) return 'akun';
  if (local.length <= 2) return local + '***';
  return local.slice(0, 2) + '***';
}

/* Tanggal UTC "YYYY-MM-DD" (reset klaim 00.00 UTC = 08.00 WITA). */
function todayUtc(nowMs) {
  return new Date(nowMs == null ? Date.now() : nowMs)
    .toISOString().slice(0, 10);
}

function isClaimedToday(checkInTime, today) {
  return typeof checkInTime === 'string'
    && checkInTime.slice(0, 10) === today;
}

/* Pesan situs dibersihkan sebelum log/state: tanpa URL/token. */
function sanitizeMsg(msg) {
  return normalizeText(String(msg == null ? '' : msg)
    .replace(/https?:\/\/\S+/g, '[url]')
    .replace(/[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
      '[token]'))
    .slice(0, 120);
}

/*
 * classifyCheckIn(http, json) ->
 *   'success_code' | 'already' | 'limit' | 'expired' | 'failed'
 * json null = respons non-JSON. code 0 belum sukses final:
 * masih wajib verifikasi checkInTime hari ini.
 */
function classifyCheckIn(http, json) {
  if (http === 401 || http === 403) return 'expired';
  if (http === 429) return 'limit';
  if (!json || typeof json !== 'object') return 'expired';
  if (json.code === 0) return 'success_code';
  var msg = String(json.msg || json.err_message || '');
  if (/already/i.test(msg)) return 'already';
  if (/ip|address|terlalu banyak|too many|limit/i.test(msg)) {
    return 'limit';
  }
  return 'failed';
}

function siteMsg(json) {
  if (!json || typeof json !== 'object') return '';
  return sanitizeMsg(json.msg || json.err_message || '');
}

/*
 * Akun boleh dicoba di IP ini? entry = status persisten akun
 * (undefined = pending baru). limit/token_failed hanya boleh
 * lagi sesudah IP berubah; status final hari ini tidak diulang.
 */
function isEligible(entry, ipKey) {
  if (!entry || !entry.status || entry.status === 'pending') {
    return true;
  }
  if (entry.status === 'limit') {
    return !!ipKey && entry.ipKey !== ipKey;
  }
  if (entry.status === 'token_failed') {
    return !!ipKey && entry.ipKey !== ipKey;
  }
  return false;
}

function statusProblem(status, ignoreAttempts) {
  if (!status) return 'status jaringan tidak terbaca';
  if (!status.enabled) {
    return 'VLESS OFF — nyalakan saklar VLESS dulu';
  }
  if (status.blocked) {
    return 'jaringan terblokir'
      + (status.blocker ? ': ' + status.blocker : '');
  }
  var max = typeof status.maxAttempts === 'number'
    ? status.maxAttempts : MAX_ATTEMPTS_DEFAULT;
  if (!ignoreAttempts && typeof status.attempts === 'number'
      && status.attempts >= max) {
    return 'percobaan sudah ' + status.attempts + '/' + max
      + ' di IP ini';
  }
  return null;
}

function attemptsText(status) {
  if (!status || typeof status.attempts !== 'number') {
    return '-/' + MAX_ATTEMPTS_DEFAULT;
  }
  var max = typeof status.maxAttempts === 'number'
    ? status.maxAttempts : MAX_ATTEMPTS_DEFAULT;
  return status.attempts + '/' + max;
}

function poolText(status) {
  if (status && typeof status.poolIndex === 'number'
      && typeof status.poolTotal === 'number'
      && status.poolTotal > 0) {
    return status.poolIndex + '/' + status.poolTotal;
  }
  return '-';
}

function ipKeyOf(status) {
  if (!status) return '';
  return String(status.activeIp || '')
    || ('pool' + poolText(status));
}

/* Diagnostik injeksi: domain diizinkan saja, URL dibuang. */
function diagPayload(hostname, result, detail) {
  return {
    host: isAllowedHost(hostname) ? String(hostname) : '',
    result: normalizeText(result).slice(0, 80),
    detail: sanitizeMsg(detail).slice(0, 160)
  };
}

/* Panel lama/baru sudah ada di DOM (anti panel dobel)? */
function hasExistingPanel(getById) {
  if (typeof getById !== 'function') return false;
  return !!(getById('xal-helper-v1') || getById('xal-helper-v2')
    || getById('xal-helper-v3') || getById('xal-helper-v4')
    || getById('xal-helper-v5') || getById('xal-helper-v6')
    || getById('xal-helper-v7')
    || getById('xal-helper-v8')
    || getById('xal-helper-v9'));
}

var OUTCOME_LABELS = {
  success: '✓ +30 (terverifikasi)',
  already: '— sudah diklaim',
  limit: '⚠ kena limit IP, antre IP berikutnya',
  token_failed: '✗ token Turnstile gagal',
  expired: '✗ JWT kedaluwarsa, perlu login ulang',
  failed: '✗ klaim gagal',
  unclear: '✗ tidak jelas — berhenti, cek manual',
  pool_exhausted: '⚠ pool VLESS habis — sisa pending dilaporkan',
  stopped: 'dihentikan manual'
};

/* ------------------------------------------------------------------ */
/* Engine klaim (murni, deps disuntik; harness Node memakai mock)      */
/* ------------------------------------------------------------------ */
/*
 * deps: {
 *   bridge(method, params) -> Promise,
 *   fetchJson(url, {jwt, body}) -> Promise<{http, json}>,
 *   getTurnstileToken() -> Promise<string>,
 *   sleep(ms) -> Promise, now() -> ms,
 *   log(line), isStopped() -> boolean
 * }
 * options: { claimAll: true } mode rotasi, { lolosFull: true }
 * mode tanpa rotasi (panel v7), { tanpaVless: true } mode
 * koneksi langsung/IP asli tanpa syarat VLESS ON (panel v9),
 * atau bentuk tes lama
 * { maxSubmits, allowRotate } yang tetap dipakai harness
 * tahap sebelumnya.
 */
function createEngine(deps, options) {
  var opts = options || {};
  var tanpaVless = !!opts.tanpaVless;
  var lolosFull = !!opts.lolosFull && !tanpaVless;
  var noRotate = lolosFull || tanpaVless;
  var claimAll = !!opts.claimAll && !noRotate;
  var maxSubmits = (claimAll || noRotate) ? Infinity
    : (typeof opts.maxSubmits === 'number' ? opts.maxSubmits : 1);
  var allowRotate = claimAll ? true
    : (noRotate ? false : !!opts.allowRotate);
  var maxRotations = claimAll ? Infinity : (noRotate ? 0 : 1);
  var afterRotateSubmits = claimAll ? Infinity : 1;

  function log(line) {
    if (deps.log) deps.log(line);
  }
  function stopped() {
    return !!(deps.isStopped && deps.isStopped());
  }

  /* Kunci IP antrean: mode langsung selalu 'direct' — status
     masih membawa IP VLESS lama yang basi saat saklar OFF. */
  function runIpKey(status) {
    return tanpaVless ? 'direct' : ipKeyOf(status);
  }

  function loadState(today) {
    return deps.bridge('helper.getState', {}).then(function (res) {
      var state = (res && res.state) || {};
      if (state.mode !== 'api-test1' || state.date !== today) {
        state = {
          mode: 'api-test1', bundle: 7, date: today,
          accounts: {}, phase: 'idle', last: null, guard: null
        };
      }
      if (!state.accounts) state.accounts = {};
      return state;
    });
  }

  function saveState(state) {
    return deps.bridge('helper.setState', { state: state });
  }

  function entryFor(state, key, name) {
    if (!state.accounts[key]) {
      state.accounts[key] = { name: name, status: 'pending' };
    }
    state.accounts[key].name = name;
    return state.accounts[key];
  }

  var runAccounts = [];

  function computeCounts(state) {
    var counts = {
      success: 0, already: 0, limit: 0, token_failed: 0,
      expired: 0, failed: 0, unclear: 0, pending: 0
    };
    runAccounts.forEach(function (account, i) {
      var entry = state.accounts[i + ':' + maskName(account.email)];
      var st = entry && entry.status ? entry.status : 'pending';
      if (st === 'pending' || st === 'limit'
          || st === 'token_failed') {
        counts.pending += 1;
        if (st !== 'pending') counts[st] += 1;
      } else if (counts[st] != null) {
        counts[st] += 1;
      }
    });
    return counts;
  }

  function finish(state, status, summary) {
    state.phase = 'done';
    state.guard = null;
    summary.counts = computeCounts(state);
    summary.pendingRemaining = summary.counts.pending;
    summary.rotations = summary.rotations || 0;
    summary.rotated = summary.rotations > 0;
    summary.attempts = tanpaVless ? null
      : (status && typeof status.attempts === 'number'
        ? status.attempts : null);
    summary.pool = tanpaVless ? '-' : poolText(status);
    state.last = {
      outcome: summary.outcome || null,
      name: summary.name || null,
      stage: summary.stage || null,
      code: summary.code == null ? null : summary.code,
      http: summary.http == null ? null : summary.http,
      msg: summary.msg || '',
      attempts: summary.attempts,
      pool: summary.pool,
      submits: summary.submits,
      rotated: summary.rotations > 0,
      rotations: summary.rotations,
      successes: summary.successes || 0,
      counts: summary.counts,
      pendingRemaining: summary.pendingRemaining,
      ts: deps.now()
    };
    return saveState(state).catch(function () { return null; })
      .then(function () { return summary; });
  }

  var rotationsDone = 0;
  var submitsAtRotate = null;
  var onRotated = null;

  function rotate(status) {
    /* Kuota IP penuh: ganti VLESS lalu buktikan IP berubah dan
       belum terpakai putaran ini. Bridge memvalidasi juga, tapi
       bundle memeriksa sendiri: IP harus ada, beda dari IP
       sebelum rotasi, dan tidak ada di daftar IP terpakai
       sebelum rotasi. Gagal di tahap mana pun = berhenti
       fail-closed, tidak klaim. Mode klaim semua: rotasi
       berulang tiap kuota penuh; mode tes lama: tepat satu. */
    if (rotationsDone >= maxRotations) {
      return Promise.reject(new Error(
        'rotasi sudah dilakukan run ini — berhenti'));
    }
    var prevIp = status && status.activeIp
      ? String(status.activeIp) : '';
    var prevUsed = (status && status.usedIps) || [];
    log('Rotasi VLESS (percobaan ' + attemptsText(status)
      + ', pool ' + poolText(status) + ')…');
    return deps.bridge('network.nextVless', {})
      .then(function () {
        return deps.bridge('network.checkIp', {});
      })
      .then(function (next) {
        var problem = statusProblem(next);
        if (problem) throw new Error(problem);
        var nextIp = next && next.activeIp
          ? String(next.activeIp) : '';
        if (!nextIp) {
          throw new Error('rotasi: IP baru tidak terbaca');
        }
        if (prevIp && nextIp === prevIp) {
          throw new Error('rotasi: IP tidak berubah');
        }
        if (prevUsed.indexOf(nextIp) !== -1) {
          throw new Error('rotasi: IP baru sudah pernah '
            + 'dipakai putaran ini');
        }
        rotationsDone += 1;
        log('Rotasi ok: IP berubah, pool ' + poolText(next)
          + ', percobaan ' + attemptsText(next) + '.');
        if (onRotated) onRotated();
        return next;
      })
      .catch(function (err) {
        throw new Error('rotasi gagal: '
          + sanitizeMsg(err && err.message)
          + ' — berhenti, tidak klaim');
      });
  }

  function run() {
    var today = todayUtc(deps.now());
    var summary = {
      submits: 0, outcome: null, name: null, stage: null,
      code: null, http: null, msg: '', skippedAlready: 0,
      successes: 0, rotated: false, rotations: 0,
      counts: null, pendingRemaining: null
    };
    var state = null;
    var status = null;
    var accounts = [];
    var consecutiveTokenFails = 0;
    var stopAfterLimit = false;
    var lastSubmitAt = 0;
    var handledInitialRotate = false;

    log('Reset klaim: ' + today + ' (UTC, 08.00 WITA).');

    return deps.bridge('helper.version', { minVersion: 1 })
      .then(function (info) {
        var methods = (info && info.methods) || [];
        if (methods.indexOf('helper.getAccounts') === -1) {
          throw new Error('app belum mendukung impor akun '
            + '(perlu v55) — berhenti');
        }
        log('Bridge v' + (info && info.bridgeVersion)
          + ', app ' + ((info && info.appVersion) || '-') + '.');
        return deps.bridge('network.status', {});
      })
      .then(function (st) {
        status = st;
        if (tanpaVless) {
          /* Koneksi langsung: saklar wajib OFF, kalau ON traffic
             tetap lewat VLESS dan label IP asli bohong. checkIp
             bridge menolak saat OFF, jadi tidak dipanggil. */
          if (!status) {
            throw new Error('status jaringan tidak terbaca'
              + ' — berhenti, tidak klaim');
          }
          if (status.enabled) {
            throw new Error('saklar VLESS masih ON — matikan '
              + 'dulu untuk mode Tanpa VLESS (koneksi '
              + 'langsung/IP asli) — berhenti, tidak klaim');
          }
          log('Mode Tanpa VLESS: koneksi langsung, IP asli '
            + 'HP terlihat A2E, tanpa rotasi.');
          return status;
        }
        var problem = statusProblem(status, lolosFull);
        if (problem && !(allowRotate
            && typeof status.attempts === 'number'
            && status.attempts >= MAX_ATTEMPTS_DEFAULT
            && status.enabled && !status.blocked)) {
          throw new Error(problem + ' — berhenti, tidak klaim');
        }
        log('Pra-syarat ok, cek IP…');
        return deps.bridge('network.checkIp', {});
      })
      .then(function (st) {
        status = st;
        if (tanpaVless) {
          return deps.bridge('helper.getAccounts', {});
        }
        var problem = statusProblem(status, lolosFull);
        if (problem) {
          if (allowRotate && status.enabled && !status.blocked
              && typeof status.attempts === 'number'
              && status.attempts >= MAX_ATTEMPTS_DEFAULT) {
            summary.stage = 'rotasi';
            return deps.bridge('helper.getAccounts', {})
              .then(function (res) {
                accounts = (res && res.accounts) || [];
                runAccounts = accounts;
                if (!accounts.length) {
                  throw new Error('belum ada akun tersimpan — '
                    + 'impor dulu lewat menu 🤖 Helper > '
                    + 'Impor akun (JWT)');
                }
                return rotate(status);
              })
              .then(function (next) {
                status = next;
                submitsAtRotate = summary.submits;
                summary.rotations = rotationsDone;
                summary.rotated = rotationsDone > 0;
                log('Akun tersimpan: ' + accounts.length + '.');
                return loadState(today);
              })
              .then(function (loaded) {
                state = loaded;
                handledInitialRotate = true;
                return afterLoadState();
              });
          }
          throw new Error(problem + ' — berhenti, tidak klaim');
        }
        log('IP ok: ' + (status.activeIp || '-')
          + ', pool ' + poolText(status)
          + ', percobaan ' + attemptsText(status) + '.');
        return deps.bridge('helper.getAccounts', {});
      })
      .then(function (res) {
        if (handledInitialRotate) return res;
        accounts = (res && res.accounts) || [];
        runAccounts = accounts;
        if (!accounts.length) {
          throw new Error('belum ada akun tersimpan — impor '
            + 'dulu lewat menu 🤖 Helper > Impor akun (JWT)');
        }
        log('Akun tersimpan: ' + accounts.length + '.');
        return loadState(today);
      })
      .then(function (loaded) {
        if (handledInitialRotate) return loaded;
        state = loaded;
        return afterLoadState();
      })
      .catch(function (err) {
        if (err && err.isSummary) return err.summary;
        summary.msg = sanitizeMsg(err && err.message);
        if (stopped()) {
          summary.outcome = 'stopped';
        } else if (summary.stage === 'rotasi'
            && /pool VLESS habis/.test(summary.msg)) {
          summary.outcome = 'pool_exhausted';
        } else if (summary.outcome === 'token_failed'
            && summary.stage === 'token') {
          /* 3 gagal token berturut-turut: outcome tetap token */
        } else {
          summary.outcome = 'unclear';
        }
        summary.stage = summary.stage || 'prasyarat';
        log('Berhenti: ' + summary.msg);
        if (state) {
          var counts = computeCounts(state);
          if (counts.pending > 0) {
            log('Sisa pending: ' + counts.pending
              + ' akun (limit ' + counts.limit
              + ', token gagal ' + counts.token_failed + ').');
          }
        }
        if (state) return finish(state, status, summary);
        return summary;
      });

    function afterLoadState() {
        if (state.guard && state.guard.key) {
          /* Reload/crash di tengah submit: hasil tidak diketahui,
             hitungan sudah tercatat sebelum submit. Tandai
             unclear dan berhenti, jangan submit ulang. */
          var guardKey = state.guard.key;
          var guardEntry = state.accounts[guardKey] || {};
          guardEntry.status = 'unclear';
          guardEntry.stage = 'submit';
          state.accounts[guardKey] = guardEntry;
          summary.outcome = 'unclear';
          summary.name = guardEntry.name || null;
          summary.stage = 'submit';
          summary.msg = 'reload di tengah submit';
          log('✗ ' + (guardEntry.name || 'akun')
            + ': reload di tengah submit — unclear, '
            + 'tidak submit ulang.');
          return finish(state, status, summary);
        }
        return processAccounts();
    }

    function processAccounts() {
      var queue = accounts.map(function (_, i) { return i; });
      var retryQueue = [];
      onRotated = function () {
        /* Antrean limit/token_failed dilayani duluan sesudah
           rotasi, sebelum pending yang belum dicoba. */
        queue = retryQueue.concat(queue);
        retryQueue = [];
      };

      function submitLimitReached() {
        if (summary.submits >= maxSubmits) return true;
        if (rotationsDone > 0 && submitsAtRotate != null
            && summary.submits
              >= submitsAtRotate + afterRotateSubmits) {
          return true;
        }
        return false;
      }

      function finalLog() {
        var counts = computeCounts(state);
        log('Selesai: ' + summary.submits + ' submit, '
          + counts.success + ' sukses, '
          + counts.already + ' sudah diklaim, '
          + counts.limit + ' limit, '
          + counts.expired + ' kedaluwarsa, '
          + counts.failed + ' gagal, '
          + counts.token_failed + ' token gagal, '
          + 'sisa pending ' + counts.pending
          + ', rotasi ' + rotationsDone + 'x'
          + (tanpaVless
            ? ' (koneksi langsung/IP asli).'
            : ', percobaan ' + attemptsText(status)
              + ', pool ' + poolText(status) + '.'));
      }

      function hasMoreAfterRotate() {
        var rest = retryQueue.concat(queue);
        for (var i = 0; i < rest.length; i++) {
          var idx = rest[i];
          var nm = maskName(accounts[idx].email);
          var entry = state.accounts[idx + ':' + nm];
          if (!entry || !entry.status
              || entry.status === 'pending'
              || entry.status === 'limit'
              || entry.status === 'token_failed') {
            return true;
          }
        }
        return false;
      }

      function next() {
        if (stopAfterLimit) {
          var limitCounts = computeCounts(state);
          summary.outcome = 'limit';
          summary.stage = 'submit';
          summary.msg = 'kena limit IP di mode '
            + (tanpaVless ? 'Tanpa VLESS' : 'Lolos Full')
            + ' — berhenti, sisa pending '
            + limitCounts.pending
            + ' akun; ganti mode Klaim semua atau pindah '
            + 'VLESS manual';
          log('Berhenti: ' + summary.msg + '.');
          finalLog();
          return finish(state, status, summary);
        }
        if (stopped()) {
          summary.outcome = 'stopped';
          summary.stage = 'manual';
          log('Dihentikan manual.');
          return finish(state, status, summary);
        }
        if (summary.outcome === 'unclear' && summary.submits > 0) {
          log('Berhenti: hasil tidak jelas, cek manual.');
          return finish(state, status, summary);
        }
        if (!queue.length && retryQueue.length
            && allowRotate && rotationsDone < maxRotations
            && !submitLimitReached()
            && summary.outcome !== 'unclear') {
          /* Hanya antrean limit/token_failed yang tersisa di IP
             ini: rotasi untuk melayani mereka di IP berikut. */
          summary.stage = 'rotasi';
          return rotate(status).then(function (nextStatus) {
            status = nextStatus;
            submitsAtRotate = summary.submits;
            summary.rotations = rotationsDone;
            summary.rotated = rotationsDone > 0;
            return next();
          });
        }
        if (submitLimitReached() || !queue.length) {
          if (!summary.outcome
              || summary.outcome === 'success'
              || summary.outcome === 'already'
              || summary.outcome === 'expired'
              || summary.outcome === 'failed'
              || summary.outcome === 'limit'
              || summary.outcome === 'token_failed') {
            var counts = computeCounts(state);
            if (counts.pending > 0 && (claimAll || noRotate)) {
              summary.outcome = summary.outcome || 'unclear';
              summary.stage = 'antrean';
              summary.msg = 'sisa pending ' + counts.pending
                + ' akun belum bisa dicoba di IP ini';
            } else if (summary.successes > 0) {
              summary.outcome = 'success';
              summary.stage = 'antrean';
              summary.msg = '';
            } else if (summary.skippedAlready > 0
                || counts.already > 0) {
              summary.outcome = 'already';
              summary.stage = 'antrean';
              summary.msg = 'semua akun pending sudah diklaim '
                + 'hari ini';
            } else if (!summary.outcome) {
              summary.outcome = 'unclear';
              summary.stage = 'antrean';
              summary.msg = 'tidak ada akun pending yang '
                + 'bisa dicoba';
            }
            if (summary.msg) log(summary.msg + '.');
          }
          finalLog();
          return finish(state, status, summary);
        }
        var index = queue.shift();
        var account = accounts[index];
        var name = maskName(account.email);
        var key = index + ':' + name;
        var entry = entryFor(state, key, name);
        if (!isEligible(entry, runIpKey(status))) {
          return next();
        }
        return precheck(account, key, name, entry)
          .then(function () {
            if (allowRotate
                && rotationsDone < maxRotations
                && (entry.status === 'limit'
                  || entry.status === 'token_failed')
                && retryQueue.indexOf(index) === -1) {
              retryQueue.push(index);
            }
            return next();
          });
      }

      function precheck(account, key, name, entry) {
        summary.stage = 'precheck';
        return deps.fetchJson(API_BASE + '/currentUser', {
          jwt: account.jwt, body: {}
        }).then(function (res) {
          var http = res && res.http;
          var json = res && res.json;
          if (http === 401 || http === 403 || !json
              || typeof json !== 'object') {
            entry.status = 'expired';
            entry.stage = 'precheck';
            entry.http = http || null;
            entry.updated = deps.now();
            summary.outcome = 'expired';
            summary.name = name;
            summary.http = http || null;
            log('✗ ' + name + ': JWT kedaluwarsa '
              + '(precheck HTTP ' + (http || '?')
              + '), perlu login ulang.');
            return saveState(state);
          }
          var checkInTime = json.data && json.data.checkInTime;
          if (isClaimedToday(checkInTime, today)) {
            entry.status = 'already';
            entry.stage = 'precheck';
            entry.updated = deps.now();
            summary.skippedAlready += 1;
            log('— ' + name + ': sudah diklaim '
              + '(tanpa kuota).');
            return saveState(state);
          }
          return claimWithToken(account, key, name, entry, 0);
        }, function (err) {
          /* Precheck gagal jaringan: belum submit, tidak makan
             kuota. Berhenti — IP/jaringan sedang tidak sehat. */
          throw new Error('precheck ' + name + ' gagal: '
            + sanitizeMsg(err && err.message));
        });
      }

      function claimWithToken(account, key, name, entry, retry) {
        if (stopped()) {
          summary.outcome = 'stopped';
          summary.stage = 'manual';
          return Promise.resolve();
        }
        summary.stage = 'token';
        var gapWait = summary.submits > 0
          ? Math.max(0, SUBMIT_GAP_MS - (deps.now() - lastSubmitAt))
          : 0;
        var wait = gapWait > 0 ? deps.sleep(gapWait)
          : Promise.resolve();
        return wait.then(function () {
          return deps.getTurnstileToken();
        }).then(function (token) {
          consecutiveTokenFails = 0;
          if (stopped()) {
            /* Berhenti diminta sebelum submit: token dibuang,
               kuota tidak termakan, akun tetap pending. */
            summary.outcome = 'stopped';
            summary.stage = 'manual';
            log('Dihentikan sebelum submit ' + name
              + ' — kuota tidak termakan.');
            return saveState(state);
          }
          return submit(account, key, name, entry, token);
        }, function (err) {
          consecutiveTokenFails += 1;
          entry.tokenRetries = (entry.tokenRetries || 0) + 1;
          entry.ipKey = runIpKey(status);
          summary.outcome = 'token_failed';
          summary.name = name;
          summary.msg = sanitizeMsg(err && err.message);
          log('✗ ' + name + ': token Turnstile gagal'
            + (retry === 0 ? ', retry sekali…' : '')
            + ' (' + summary.msg + ')');
          if (retry === 0 && consecutiveTokenFails < 3
              && !stopped()) {
            return saveState(state).then(function () {
              return deps.sleep(1000);
            }).then(function () {
              return claimWithToken(account, key, name, entry, 1);
            });
          }
          entry.status = 'token_failed';
          entry.stage = 'token';
          entry.updated = deps.now();
          return saveState(state).then(function () {
            if (consecutiveTokenFails >= 3) {
              throw new Error('Turnstile gagal 3x '
                + 'berturut-turut — berhenti');
            }
          });
        });
      }

      function submit(account, key, name, entry, token) {
        summary.stage = 'submit';
        /* Guard persisten DULU, lalu catat kuota, baru submit.
           Gagal simpan/catat = tidak submit sama sekali. */
        state.phase = 'submitting';
        state.guard = { key: key, ts: deps.now() };
        return saveState(state).then(function () {
          /* Lolos Full: attempts sudah 4/4 = jangan panggil
             recordAttempt melewati batas (bridge menolak);
             submit dihitung lokal di summary. Guard persisten
             di atas tetap anti-dobel. */
          if (tanpaVless) {
            /* Bridge menolak recordAttempt saat OFF; submit
               dihitung lokal, guard persisten anti-dobel. */
            return status;
          }
          if (lolosFull && status
              && typeof status.attempts === 'number'
              && status.attempts >= MAX_ATTEMPTS_DEFAULT) {
            return status;
          }
          return deps.bridge('network.recordAttempt', {})
            .catch(function (err) {
              if (lolosFull) return status;
              throw err;
            });
        }).then(function (st) {
          status = st;
          summary.submits += 1;
          lastSubmitAt = deps.now();
          log('Submit ' + name + '… '
            + (tanpaVless
              ? 'koneksi langsung (IP asli), submit run ini '
                + summary.submits
              : 'percobaan ' + attemptsText(status)
                + ', pool ' + poolText(status)
                + (lolosFull
                  ? ', submit run ini ' + summary.submits
                    + ' (Lolos Full, tanpa rotasi)' : ''))
            + '.');
          return deps.fetchJson(API_BASE + '/user/checkIn', {
            jwt: account.jwt,
            body: { type: 'turnstile', turnstile_token: token }
          }).then(function (res) {
            return handleSubmitResult(account, key, name, entry, res);
          }, function (err) {
            /* Submit terkirim tapi respons hilang: unclear,
               berhenti untuk dicek, kuota sudah terhitung. */
            entry.status = 'unclear';
            entry.stage = 'submit';
            entry.updated = deps.now();
            summary.outcome = 'unclear';
            summary.name = name;
            summary.msg = sanitizeMsg(err && err.message);
            log('✗ ' + name + ': respons submit hilang ('
              + summary.msg + ') — unclear, berhenti.');
            state.guard = null;
            return saveState(state).then(function () {
              var done = new Error('unclear');
              done.isSummary = true;
              return finish(state, status, summary)
                .then(function (s) {
                  done.summary = s;
                  throw done;
                });
            });
          });
        }).then(function () {
          state.guard = null;
          return saveState(state);
        }).then(function () {
          /* Kuota IP penuh + masih ada akun untuk sesudah
             rotasi (termasuk antrean limit akun ini) = rotasi
             tepat sekali, lalu satu akun lagi. Antrean akun
             limit/token_failed saat ini dimasukkan dulu agar
             ikut dilayani sesudah rotasi. */
          if (allowRotate && rotationsDone < maxRotations
              && summary.submits < maxSubmits
              && !stopped()
              && summary.outcome !== 'unclear'
              && typeof status.attempts === 'number'
              && status.attempts >= MAX_ATTEMPTS_DEFAULT) {
            var idx = Number(key.split(':')[0]);
            if ((entry.status === 'limit'
                || entry.status === 'token_failed')
                && retryQueue.indexOf(idx) === -1) {
              retryQueue.push(idx);
            }
            if (!hasMoreAfterRotate()) return null;
            summary.stage = 'rotasi';
            return rotate(status).then(function (nextStatus) {
              status = nextStatus;
              submitsAtRotate = summary.submits;
              summary.rotations = rotationsDone;
              summary.rotated = rotationsDone > 0;
            });
          }
          return null;
        });
      }

      function handleSubmitResult(account, key, name, entry, res) {
        var http = res && res.http;
        var json = res && res.json;
        var kind = classifyCheckIn(http, json);
        summary.name = name;
        summary.http = http || null;
        summary.code = json && typeof json.code === 'number'
          ? json.code : null;
        summary.msg = siteMsg(json);
        entry.http = http || null;
        entry.code = summary.code;
        entry.msg = summary.msg;
        entry.updated = deps.now();

        if (kind === 'success_code') {
          summary.stage = 'verifikasi';
          return deps.fetchJson(API_BASE + '/currentUser', {
            jwt: account.jwt, body: {}
          }).then(function (verify) {
            var vjson = verify && verify.json;
            var checkInTime = vjson && vjson.data
              && vjson.data.checkInTime;
            if (isClaimedToday(checkInTime, today)) {
              entry.status = 'success';
              entry.stage = 'verifikasi';
              summary.outcome = 'success';
              summary.successes += 1;
              log('✓ ' + name + ' +30 (terverifikasi).');
            } else {
              entry.status = 'unclear';
              entry.stage = 'verifikasi';
              summary.outcome = 'unclear';
              summary.msg = 'code 0 tapi checkInTime '
                + 'belum hari ini';
              log('✗ ' + name + ': ' + summary.msg
                + ' — unclear, berhenti.');
            }
            return saveState(state);
          }, function (err) {
            entry.status = 'unclear';
            entry.stage = 'verifikasi';
            summary.outcome = 'unclear';
            summary.msg = sanitizeMsg(err && err.message);
            log('✗ ' + name + ': verifikasi gagal ('
              + summary.msg + ') — unclear, berhenti.');
            return saveState(state);
          });
        }

        if (kind === 'already') {
          entry.status = 'already';
          entry.stage = 'submit';
          summary.outcome = 'already';
          log('— ' + name + ': sudah diklaim (submit).');
        } else if (kind === 'limit') {
          entry.status = 'limit';
          entry.stage = 'submit';
          entry.ipKey = runIpKey(status);
          summary.outcome = 'limit';
          if (noRotate) {
            stopAfterLimit = true;
            log('⚠ ' + name + ': kena limit IP di mode '
              + (tanpaVless ? 'Tanpa VLESS' : 'Lolos Full')
              + ' — run berhenti, tidak retry, '
              + 'tidak rotasi otomatis.');
          } else {
            log('⚠ ' + name + ': kena limit IP, antre '
              + 'IP berikutnya (tidak retry di IP ini).');
          }
        } else if (kind === 'expired') {
          entry.status = 'expired';
          entry.stage = 'submit';
          summary.outcome = 'expired';
          log('✗ ' + name + ': JWT kedaluwarsa (submit HTTP '
            + (http || '?') + '), perlu login ulang.');
        } else {
          entry.status = 'failed';
          entry.stage = 'submit';
          summary.outcome = 'failed';
          log('✗ ' + name + ': klaim gagal'
            + (summary.code != null
              ? ' (code ' + summary.code + ')' : '')
            + (summary.msg ? ' — ' + summary.msg : '') + '.');
        }
        return saveState(state);
      }

      return next();
    }
  }

  return { run: run };
}


/*
 * createTurnstileGetter(env) -> getTurnstileToken()
 *
 * Bundle dieksekusi di isolated world content script, sedangkan
 * api.js Turnstile yang di-append ke <head> berjalan di page
 * world: window.turnstile tidak terlihat dari content script.
 * Jalur yang benar di Gecko/Firefox: ambil objeknya lewat
 * window.wrappedJSObject (page window), cloneInto opsi+callback
 * ke page world, render ke elemen DOM bersama (wrappedJSObject
 * elemen), lalu poll getResponse(widgetId) sampai token keluar.
 * Callback tetap dipasang untuk gagal cepat (error/expired),
 * tapi polling adalah jalur utama bila callback lintas dunia
 * tidak terpanggil. Tanpa inline script: CSP halaman tidak
 * bisa memblokir jalur ini. Token tidak pernah di-log.
 *
 * env (untuk harness): { window, document, setTimeout,
 * clearTimeout, cloneInto, exportFunction, sitekey, timeoutMs,
 * loadTimeoutMs, pollMs, getMount }.
 * getMount() -> elemen slot widget di panel (terlihat); tanpa
 * itu widget dirender fixed di atas panel, tetap terlihat.
 */
function createTurnstileGetter(env) {
  env = env || {};
  var win = env.window
    || (typeof window !== 'undefined' ? window : null);
  var doc = env.document
    || (typeof document !== 'undefined' ? document : null);
  var setT = env.setTimeout || setTimeout;
  var clearT = env.clearTimeout || clearTimeout;
  var cloneIntoFn = env.cloneInto
    || (typeof cloneInto !== 'undefined' ? cloneInto : null);
  var sitekey = env.sitekey || TURNSTILE_SITEKEY;
  var timeoutMs = env.timeoutMs || TURNSTILE_TIMEOUT_MS;
  var loadTimeoutMs = env.loadTimeoutMs || 15000;
  var pollMs = env.pollMs || 500;

  function pageWindow() {
    try {
      return (win && win.wrappedJSObject) || win;
    } catch (e) {
      return win;
    }
  }

  function pageTurnstile() {
    var pw = pageWindow();
    try {
      if (pw && pw.turnstile) return pw.turnstile;
    } catch (e) {}
    try {
      return (win && win.turnstile) || null;
    } catch (e) {
      return null;
    }
  }

  function loadTurnstile() {
    return new Promise(function (resolve, reject) {
      var existing = pageTurnstile();
      if (existing) return resolve(existing);
      if (!doc) {
        return reject(new Error('dokumen tidak tersedia'));
      }
      var settled = false;
      var waited = 0;
      function poll() {
        if (settled) return;
        var ts = pageTurnstile();
        if (ts) {
          settled = true;
          return resolve(ts);
        }
        waited += 250;
        if (waited >= loadTimeoutMs) {
          settled = true;
          return reject(new Error(
            'Turnstile tidak muncul di dunia halaman'));
        }
        setT(poll, 250);
      }
      var script = doc.createElement('script');
      script.src = 'https://challenges.cloudflare.com'
        + '/turnstile/v0/api.js';
      script.async = true;
      script.onload = function () { poll(); };
      script.onerror = function () {
        if (!settled) {
          settled = true;
          reject(new Error('gagal memuat Turnstile'));
        }
      };
      (doc.head || doc.body || doc.documentElement)
        .appendChild(script);
      /* onload bisa terlewat bila script sudah termuat sebagian;
         polling yang sama menjaga kedua kasus. */
      setT(poll, 250);
    });
  }

  function getTurnstileToken() {
    return loadTurnstile().then(function (ts) {
      return new Promise(function (resolve, reject) {
        var div = doc.createElement('div');
        var mount = null;
        try {
          mount = env.getMount ? env.getMount() : null;
        } catch (e) {}
        if (mount && mount.appendChild) {
          div.style.cssText = 'width:100%;min-height:65px';
          mount.appendChild(div);
          try { mount.style.display = 'block'; } catch (e) {}
        } else {
          div.style.cssText = 'position:fixed;right:12px;'
            + 'bottom:12px;z-index:2147483646;width:300px;'
            + 'max-width:calc(100vw - 24px);min-height:65px;'
            + 'background:#14161a;border-radius:8px';
          doc.body.appendChild(div);
        }
        var done = false;
        var widgetId = null;
        var timer = null;
        var pollTimer = null;
        function cleanup() {
          if (timer) clearT(timer);
          if (pollTimer) clearT(pollTimer);
          try {
            if (ts.remove && widgetId != null) {
              ts.remove(widgetId);
            }
          } catch (e) {}
          try { div.remove(); } catch (e) {}
          try {
            if (mount) mount.style.display = 'none';
          } catch (e) {}
        }
        function succeed(token) {
          if (done || !token) return;
          done = true;
          cleanup();
          resolve(token);
        }
        function fail(err) {
          if (done) return;
          done = true;
          cleanup();
          reject(err);
        }
        var options = {
          sitekey: sitekey,
          size: TURNSTILE_SIZE,
          appearance: 'always',
          callback: function (token) { succeed(token); },
          'error-callback': function () {
            fail(new Error('Turnstile error'));
          },
          'expired-callback': function () {
            fail(new Error('token Turnstile kedaluwarsa'));
          }
        };
        try {
          var pw = pageWindow();
          var renderOptions = options;
          if (cloneIntoFn && pw && pw !== win) {
            renderOptions = cloneIntoFn(options, pw,
              { cloneFunctions: true });
          }
          var target = div;
          try {
            target = div.wrappedJSObject || div;
          } catch (e) {}
          widgetId = ts.render(target, renderOptions);
          try {
            var promise = ts.execute(widgetId);
            if (promise && promise.catch) {
              promise.catch(function () {});
            }
          } catch (e) {}
        } catch (e) {
          return fail(e);
        }
        /* Jalur utama: poll getResponse. Callback lintas dunia
           hanya mempercepat gagal; token tetap tertangkap di
           sini walau callback tidak pernah terpanggil. */
        var elapsed = 0;
        (function pollToken() {
          if (done) return;
          var token = null;
          try {
            token = ts.getResponse
              ? ts.getResponse(widgetId) : null;
          } catch (e) {}
          if (token) return succeed(token);
          elapsed += pollMs;
          if (elapsed >= timeoutMs) {
            return fail(new Error('Turnstile timeout '
              + Math.round(timeoutMs / 1000) + ' dtk'));
          }
          pollTimer = setT(pollToken, pollMs);
        })();
        timer = setT(function () {
          fail(new Error('Turnstile timeout '
            + Math.round(timeoutMs / 1000) + ' dtk'));
        }, timeoutMs + pollMs);
      });
    });
  }

  return getTurnstileToken;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    ALLOWED_HOSTS: ALLOWED_HOSTS,
    LOGIN_HOST: LOGIN_HOST,
    VIDEO_HOST: VIDEO_HOST,
    API_BASE: API_BASE,
    isAllowedHost: isAllowedHost,
    maskName: maskName,
    todayUtc: todayUtc,
    isClaimedToday: isClaimedToday,
    sanitizeMsg: sanitizeMsg,
    classifyCheckIn: classifyCheckIn,
    isEligible: isEligible,
    statusProblem: statusProblem,
    attemptsText: attemptsText,
    poolText: poolText,
    diagPayload: diagPayload,
    hasExistingPanel: hasExistingPanel,
    OUTCOME_LABELS: OUTCOME_LABELS,
    createEngine: createEngine,
    createTurnstileGetter: createTurnstileGetter,
    TURNSTILE_SIZE: TURNSTILE_SIZE,
    TURNSTILE_TIMEOUT_MS: TURNSTILE_TIMEOUT_MS
  };
}

/* ------------------------------------------------------------------ */
/* Bagian browser — panel Helper v9, hanya domain diizinkan      */
/* ------------------------------------------------------------------ */

var isBrowser = typeof window !== 'undefined'
  && typeof document !== 'undefined'
  && typeof location !== 'undefined';

if (isBrowser && isAllowedHost(location.hostname)
    && !window.__xalHelperV9Loaded
    && !hasExistingPanel(function (id) {
      return document.getElementById(id);
    })) {
  window.__xalHelperV9Loaded = true;
  initHelperV9();
}

function initHelperV9() {
  var PANEL_ID = 'xal-helper-v1';
  var isVideoPage = location.hostname === VIDEO_HOST;
  var running = false;
  var stopped = false;
  var els = {};

  function el(tag, text, style) {
    var node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (style) node.setAttribute('style', style);
    return node;
  }

  function buildPanel() {
    var panel = el('div', null,
      'position:fixed;right:12px;bottom:12px;z-index:2147483647;'
      + 'width:min(320px,calc(100vw - 24px));box-sizing:border-box;'
      + 'background:#14161a;color:#f2f3f5;border:1px solid #2c2f36;'
      + 'border-radius:12px;padding:12px;'
      + 'font:13px/1.45 system-ui,sans-serif;'
      + 'box-shadow:0 8px 28px rgba(0,0,0,.45)');
    panel.id = PANEL_ID;
    panel.appendChild(el('div', 'Helper v9 • Klaim semua / Lolos Full / Tanpa VLESS',
      'font-weight:700;font-size:14px;margin-bottom:6px'));
    els.net = el('div', 'Jaringan: …',
      'color:#c9ccd4;white-space:pre-line');
    panel.appendChild(els.net);
    els.result = el('div', '',
      'margin-top:8px;white-space:pre-line;display:none;'
      + 'background:#1d2026;border:1px solid #2c2f36;'
      + 'border-radius:8px;padding:8px');
    panel.appendChild(els.result);
    els.turnstile = el('div', null,
      'margin-top:8px;display:none;background:#1d2026;'
      + 'border:1px solid #2c2f36;border-radius:8px;padding:8px');
    els.turnstile.appendChild(el('div',
      'Verifikasi Turnstile — tap kotaknya bila diminta:',
      'color:#c9ccd4;margin-bottom:6px'));
    els.turnstileSlot = el('div', null, 'width:100%');
    els.turnstile.appendChild(els.turnstileSlot);
    panel.appendChild(els.turnstile);
    var row = el('div', null, 'display:flex;gap:8px;margin-top:10px');
    els.start = el('button',
      isVideoPage ? '▶ Klaim semua' : 'Buka video.a2e.ai dulu',
      'flex:1;background:' + (isVideoPage ? '#1f9d55' : '#2c2f36')
      + ';color:#fff;border:0;border-radius:8px;'
      + 'padding:9px 10px;font-weight:700;cursor:pointer');
    els.start.disabled = !isVideoPage;
    els.start.addEventListener('click', function () {
      startTest('klaim');
    });
    row.appendChild(els.start);
    els.lolos = el('button', '▶ Lolos Full',
      'flex:1;background:' + (isVideoPage ? '#7c3aed' : '#2c2f36')
      + ';color:#fff;border:0;border-radius:8px;'
      + 'padding:9px 10px;font-weight:700;cursor:pointer');
    els.lolos.disabled = !isVideoPage;
    els.lolos.addEventListener('click', function () {
      startTest('lolos');
    });
    row.appendChild(els.lolos);
    panel.appendChild(row);
    var rowDirect = el('div', null,
      'display:flex;gap:8px;margin-top:8px');
    els.direct = el('button', '▶ Tanpa VLESS (IP asli)',
      'flex:1;background:' + (isVideoPage ? '#d97706' : '#2c2f36')
      + ';color:#fff;border:0;border-radius:8px;'
      + 'padding:9px 10px;font-weight:700;cursor:pointer');
    els.direct.disabled = !isVideoPage;
    els.direct.addEventListener('click', function () {
      startTest('langsung');
    });
    rowDirect.appendChild(els.direct);
    panel.appendChild(rowDirect);
    panel.appendChild(el('div',
      'Tanpa VLESS = koneksi langsung, IP asli HP terlihat '
      + 'A2E. Saklar VLESS harus OFF.',
      'color:#e8b26a;margin-top:6px;font-size:12px'));
    var rowStop = el('div', null,
      'display:flex;gap:8px;margin-top:8px');
    els.stop = el('button', 'Berhenti',
      'flex:1;background:#2c2f36;color:#f2f3f5;border:0;'
      + 'border-radius:8px;padding:9px 10px;font-weight:700;'
      + 'cursor:pointer');
    els.stop.addEventListener('click', function () {
      stopped = true;
      log('Berhenti diminta — langkah berikutnya tidak jalan; '
        + 'submit yang sudah terkirim tetap diverifikasi.');
    });
    rowStop.appendChild(els.stop);
    panel.appendChild(rowStop);
    els.log = el('div', null,
      'margin-top:10px;max-height:170px;overflow:auto;'
      + 'color:#aeb3bf;font-size:12px;white-space:pre-line');
    panel.appendChild(els.log);
    document.body.appendChild(panel);
    els.panel = panel;
  }

  function log(message) {
    var time = new Date().toTimeString().slice(0, 8);
    if (els.log) {
      var lines = (els.log.textContent
        ? els.log.textContent.split('\n') : [])
        .concat([time + ' ' + message]).slice(-30);
      els.log.textContent = lines.join('\n');
      els.log.scrollTop = els.log.scrollHeight;
    }
  }

  function showResult(lines) {
    if (!els.result) return;
    els.result.textContent = lines.join('\n');
    els.result.style.display = 'block';
  }

  function renderStatus(status, accountCount) {
    if (!els.net) return;
    if (!status) {
      els.net.textContent = 'Jaringan: tidak terbaca';
      return;
    }
    var lines = [
      'Jaringan: ' + (status.enabled ? 'ON' : 'OFF')
        + ' • pool ' + poolText(status)
        + ' • percobaan ' + attemptsText(status)
        + (status.enabled ? ''
          : ' (mode Tanpa VLESS siap, IP asli)'),
      'IP: ' + (status.activeIp || '-')
        + (accountCount == null ? ''
          : ' • akun tersimpan: ' + accountCount)
    ];
    if (status.blocked) {
      lines.push('Terblokir: ' + (status.blocker || 'ya'));
    }
    els.net.textContent = lines.join('\n');
  }

  function bridge() {
    var b = window.__xalHelperBridge;
    return b && typeof b.call === 'function' ? b : null;
  }

  function callBridge(method, params) {
    var b = bridge();
    if (!b) return Promise.reject(new Error('bridge tidak tersedia'));
    return Promise.race([
      Promise.resolve().then(function () {
        return b.call(method, params || {});
      }),
      new Promise(function (_, reject) {
        setTimeout(function () {
          reject(new Error(method + ' timeout 60 dtk'));
        }, 60000);
      })
    ]);
  }

  function reportDiag(result, detail) {
    if (!bridge()) return;
    callBridge('helper.reportDiag',
      diagPayload(location.hostname, result, detail))
      .catch(function () {});
  }

  function fetchJson(url, options) {
    return fetch(url, {
      method: 'POST',
      credentials: 'omit',
      headers: {
        'Content-Type': 'application/json;charset=utf-8',
        'Authorization': 'Bearer ' + options.jwt
      },
      body: JSON.stringify(options.body || {})
    }).then(function (response) {
      return response.text().then(function (text) {
        var json = null;
        try { json = JSON.parse(text); } catch (e) { json = null; }
        return { http: response.status, json: json };
      });
    });
  }

  var getTurnstileToken = createTurnstileGetter({
    getMount: function () { return els.turnstile || null; }
  });

  function refreshHeader() {
    var accountCount = null;
    return callBridge('helper.accountsInfo', {})
      .then(function (info) {
        accountCount = info && typeof info.count === 'number'
          ? info.count : null;
      })
      .catch(function () { return null; })
      .then(function () {
        return callBridge('network.status', {});
      })
      .then(function (status) {
        renderStatus(status, accountCount);
        return status;
      })
      .catch(function (err) {
        renderStatus(null, accountCount);
        log('Status gagal dibaca: ' + err.message);
        return null;
      });
  }

  function startTest(mode) {
    if (running) {
      log('Sudah berjalan — tidak mulai dobel.');
      return;
    }
    if (!isVideoPage) {
      log('Mesin API jalan di video.a2e.ai — buka halaman itu dulu.');
      return;
    }
    running = true;
    stopped = false;
    if (els.start) els.start.disabled = true;
    if (els.lolos) els.lolos.disabled = true;
    if (els.direct) els.direct.disabled = true;
    log(mode === 'langsung'
      ? 'Mulai Tanpa VLESS (mesin API, koneksi langsung/IP '
        + 'asli HP, tanpa rotasi)…'
      : mode === 'lolos'
        ? 'Mulai Lolos Full (mesin API, satu IP, tanpa rotasi)…'
        : 'Mulai Klaim semua (mesin API, rotasi tiap 4/4)…');
    var engine = createEngine({
      bridge: callBridge,
      fetchJson: fetchJson,
      getTurnstileToken: getTurnstileToken,
      sleep: function (ms) {
        return new Promise(function (resolve) {
          setTimeout(resolve, ms);
        });
      },
      now: function () { return Date.now(); },
      log: log,
      isStopped: function () { return stopped; }
    }, mode === 'langsung' ? { tanpaVless: true }
      : mode === 'lolos' ? { lolosFull: true }
        : { claimAll: true });
    engine.run().then(function (summary) {
      showResult([
        'Akun: ' + (summary.name || '-'),
        'Hasil: ' + (OUTCOME_LABELS[summary.outcome]
          || summary.outcome || '-')
          + (summary.msg ? ' (' + summary.msg + ')' : ''),
        'Tahap: ' + (summary.stage || '-')
          + (summary.code != null ? ' • code ' + summary.code : '')
          + (summary.http != null ? ' • HTTP ' + summary.http : ''),
        'Submit: ' + summary.submits
          + ' • sukses ' + (summary.successes || 0)
          + ' • rotasi ' + (summary.rotations || 0) + 'x'
          + ' • percobaan ' + (summary.attempts == null
            ? '-' : summary.attempts) + '/4'
          + ' • pool ' + (summary.pool || '-'),
        summary.counts
          ? 'Sudah diklaim ' + summary.counts.already
            + ' • limit ' + summary.counts.limit
            + ' • kedaluwarsa ' + summary.counts.expired
            + ' • gagal ' + summary.counts.failed
            + ' • token gagal ' + summary.counts.token_failed
            + ' • sisa pending ' + summary.pendingRemaining
          : 'Sisa pending: -',
        'Berhenti — ' + (mode === 'langsung'
          ? 'Tanpa VLESS'
          : mode === 'lolos' ? 'Lolos Full' : 'klaim semua')
          + ' selesai.'
      ]);
      log('Selesai ' + (mode === 'langsung'
        ? 'Tanpa VLESS.'
        : mode === 'lolos' ? 'Lolos Full.' : 'Klaim semua.'));
      return refreshHeader();
    }).catch(function (err) {
      log('Berhenti: ' + sanitizeMsg(err && err.message));
    }).then(function () {
      running = false;
      if (els.start && isVideoPage) els.start.disabled = false;
      if (els.lolos && isVideoPage) els.lolos.disabled = false;
      if (els.direct && isVideoPage) els.direct.disabled = false;
    });
  }

  function boot() {
    if (!document.body) {
      document.addEventListener('DOMContentLoaded', boot);
      return;
    }
    if (hasExistingPanel(function (id) {
      return document.getElementById(id);
    })) return;
    var fallback = document.getElementById('xal-helper-fallback');
    if (fallback) fallback.remove();
    buildPanel();
    reportDiag('panel terpasang', 'Helper v9');
    log(isVideoPage
      ? 'Di video.a2e.ai — siap Klaim semua / Lolos Full / '
        + 'Tanpa VLESS.'
      : 'Di halaman login — mesin API jalan di video.a2e.ai.');
    if (!bridge()) {
      renderStatus(null, null);
      log('Bridge tidak tersedia — tidak klaim apa pun.');
      reportDiag('panel tanpa bridge', 'bridge tidak tersedia');
      return;
    }
    refreshHeader().then(function () {
      return callBridge('helper.getState', {});
    }).then(function (res) {
      var state = (res && res.state) || {};
      if (state.mode === 'api-test1'
          && state.date === todayUtc(Date.now())
          && state.last && state.last.outcome) {
        showResult([
          'Jalan terakhir: ' + (state.last.name || '-'),
          'Hasil: ' + (OUTCOME_LABELS[state.last.outcome]
            || state.last.outcome),
          'Percobaan: ' + (state.last.attempts == null
            ? '-' : state.last.attempts) + '/4'
            + ' • pool ' + (state.last.pool || '-')
        ]);
      }
    }).catch(function () { return null; });
  }

  boot();
}
