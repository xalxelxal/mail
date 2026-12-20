'use strict';
/*
 * Helper v5 — Tes 4 akun + rotasi IP, mesin API (xalxelxal)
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
 *   2. token Turnstile invisible BARU untuk tiap submit.
 *   3. POST /api/v1/user/checkIn; code 0 diverifikasi ulang
 *      lewat currentUser (checkInTime hari ini) sebelum sukses.
 * Aturan keras tahap ini (Tes 1 akun bundle v4 sudah lulus di HP):
 * - Mode Tes 4 + rotasi: jalan sampai 4 submit run ini ATAU
 *   percobaan IP mencapai 4/4 (mana dulu), lalu TEPAT SATU
 *   rotasi VLESS dengan bukti IP berubah + belum terpakai,
 *   lalu tepat SATU akun lagi, lalu berhenti sendiri. Total
 *   maks 5 submit per jalan. Belum mode semua akun.
 * - Rotasi gagal / IP sama / IP lama / pool habis = berhenti
 *   fail-closed, tidak klaim di IP yang tidak terbukti.
 * - Antrean limit/token_failed dilayani sesudah rotasi, dalam
 *   batas 5 submit, sebelum akun pending yang belum dicoba.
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

function statusProblem(status) {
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
  if (typeof status.attempts === 'number'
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
    || getById('xal-helper-v5'));
}

var OUTCOME_LABELS = {
  success: '✓ +30 (terverifikasi)',
  already: '— sudah diklaim',
  limit: '⚠ kena limit IP, antre IP berikutnya',
  token_failed: '✗ token Turnstile gagal',
  expired: '✗ JWT kedaluwarsa, perlu login ulang',
  failed: '✗ klaim gagal',
  unclear: '✗ tidak jelas — berhenti, cek manual',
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
 * options: { maxSubmits (panel v5: 5), allowRotate (panel: true) }
 */
function createEngine(deps, options) {
  var opts = options || {};
  var maxSubmits = typeof opts.maxSubmits === 'number'
    ? opts.maxSubmits : 1;
  var allowRotate = !!opts.allowRotate;

  function log(line) {
    if (deps.log) deps.log(line);
  }
  function stopped() {
    return !!(deps.isStopped && deps.isStopped());
  }

  function loadState(today) {
    return deps.bridge('helper.getState', {}).then(function (res) {
      var state = (res && res.state) || {};
      if (state.mode !== 'api-test1' || state.date !== today) {
        state = {
          mode: 'api-test1', bundle: 5, date: today,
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

  function finish(state, status, summary) {
    state.phase = 'done';
    state.guard = null;
    summary.attempts = status && typeof status.attempts === 'number'
      ? status.attempts : null;
    summary.pool = poolText(status);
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
      rotated: !!summary.rotated,
      successes: summary.successes || 0,
      ts: deps.now()
    };
    return saveState(state).catch(function () { return null; })
      .then(function () { return summary; });
  }

  var rotated = false;
  var submitsAtRotate = null;
  var onRotated = null;

  function rotate(status) {
    /* Kuota IP penuh: ganti VLESS lalu buktikan IP berubah dan
       belum terpakai putaran ini. Bridge memvalidasi juga, tapi
       bundle memeriksa sendiri: IP harus ada, beda dari IP
       sebelum rotasi, dan tidak ada di daftar IP terpakai
       sebelum rotasi. Gagal di tahap mana pun = berhenti
       fail-closed, tidak klaim. Tepat satu rotasi per jalan. */
    if (rotated) {
      return Promise.reject(new Error(
        'rotasi sudah dilakukan run ini — berhenti'));
    }
    var prevIp = status && status.activeIp
      ? String(status.activeIp) : '';
    var prevUsed = (status && status.usedIps) || [];
    log('Kuota IP penuh (' + attemptsText(status)
      + ', pool ' + poolText(status) + ') — rotasi VLESS…');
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
        rotated = true;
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
      successes: 0, rotated: false
    };
    var state = null;
    var status = null;
    var accounts = [];
    var consecutiveTokenFails = 0;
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
        var problem = statusProblem(status);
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
        var problem = statusProblem(status);
        if (problem) {
          if (allowRotate && status.enabled && !status.blocked
              && typeof status.attempts === 'number'
              && status.attempts >= MAX_ATTEMPTS_DEFAULT) {
            summary.stage = 'rotasi';
            return deps.bridge('helper.getAccounts', {})
              .then(function (res) {
                accounts = (res && res.accounts) || [];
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
                summary.rotated = true;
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
        summary.outcome = stopped() ? 'stopped' : 'unclear';
        summary.stage = summary.stage || 'prasyarat';
        summary.msg = sanitizeMsg(err && err.message);
        log('Berhenti: ' + summary.msg);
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
        if (rotated && submitsAtRotate != null
            && summary.submits >= submitsAtRotate + 1) {
          return true;
        }
        return false;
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
        if (submitLimitReached() || !queue.length) {
          if (!summary.outcome) {
            summary.outcome = summary.skippedAlready > 0
              ? 'already' : 'unclear';
            summary.stage = 'antrean';
            summary.msg = summary.skippedAlready > 0
              ? 'semua akun pending sudah diklaim hari ini'
              : 'tidak ada akun pending yang bisa dicoba';
            log(summary.msg + '.');
          }
          log('Selesai: ' + summary.submits + ' submit, '
            + summary.successes + ' sukses'
            + (summary.rotated ? ', rotasi 1x ok' : '')
            + ', percobaan ' + attemptsText(status)
            + ', pool ' + poolText(status) + '.');
          return finish(state, status, summary);
        }
        var index = queue.shift();
        var account = accounts[index];
        var name = maskName(account.email);
        var key = index + ':' + name;
        var entry = entryFor(state, key, name);
        if (!isEligible(entry, ipKeyOf(status))) {
          return next();
        }
        return precheck(account, key, name, entry)
          .then(function () {
            if (!rotated && allowRotate
                && (entry.status === 'limit'
                  || entry.status === 'token_failed')) {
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
          return submit(account, key, name, entry, token);
        }, function (err) {
          consecutiveTokenFails += 1;
          entry.tokenRetries = (entry.tokenRetries || 0) + 1;
          entry.ipKey = ipKeyOf(status);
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
          return deps.bridge('network.recordAttempt', {});
        }).then(function (st) {
          status = st;
          summary.submits += 1;
          lastSubmitAt = deps.now();
          log('Submit ' + name + '… percobaan '
            + attemptsText(status) + ', pool '
            + poolText(status) + '.');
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
          if (allowRotate && !rotated
              && summary.submits < maxSubmits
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
              summary.rotated = true;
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
          entry.ipKey = ipKeyOf(status);
          summary.outcome = 'limit';
          log('⚠ ' + name + ': kena limit IP, antre '
            + 'IP berikutnya (tidak retry di IP ini).');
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
 * loadTimeoutMs, pollMs }.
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
  var timeoutMs = env.timeoutMs || 60000;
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
        div.style.cssText = 'position:fixed;right:8px;'
          + 'bottom:8px;z-index:2147483646';
        doc.body.appendChild(div);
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
          size: 'invisible',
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
    createTurnstileGetter: createTurnstileGetter
  };
}

/* ------------------------------------------------------------------ */
/* Bagian browser — panel Tes 4 + rotasi, hanya domain diizinkan    */
/* ------------------------------------------------------------------ */

var isBrowser = typeof window !== 'undefined'
  && typeof document !== 'undefined'
  && typeof location !== 'undefined';

if (isBrowser && isAllowedHost(location.hostname)
    && !window.__xalHelperV5Loaded
    && !hasExistingPanel(function (id) {
      return document.getElementById(id);
    })) {
  window.__xalHelperV5Loaded = true;
  initHelperV5();
}

function initHelperV5() {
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
    panel.appendChild(el('div', 'Helper v5 • Tes 4 + rotasi',
      'font-weight:700;font-size:14px;margin-bottom:6px'));
    els.net = el('div', 'Jaringan: …',
      'color:#c9ccd4;white-space:pre-line');
    panel.appendChild(els.net);
    els.result = el('div', '',
      'margin-top:8px;white-space:pre-line;display:none;'
      + 'background:#1d2026;border:1px solid #2c2f36;'
      + 'border-radius:8px;padding:8px');
    panel.appendChild(els.result);
    var row = el('div', null, 'display:flex;gap:8px;margin-top:10px');
    els.start = el('button',
      isVideoPage ? '▶ Tes 4 + rotasi' : 'Buka video.a2e.ai dulu',
      'flex:1;background:' + (isVideoPage ? '#1f9d55' : '#2c2f36')
      + ';color:#fff;border:0;border-radius:8px;'
      + 'padding:9px 10px;font-weight:700;cursor:pointer');
    els.start.disabled = !isVideoPage;
    els.start.addEventListener('click', function () { startTest(); });
    row.appendChild(els.start);
    els.stop = el('button', 'Berhenti',
      'flex:1;background:#2c2f36;color:#f2f3f5;border:0;'
      + 'border-radius:8px;padding:9px 10px;font-weight:700;'
      + 'cursor:pointer');
    els.stop.addEventListener('click', function () {
      stopped = true;
      log('Berhenti diminta — langkah berikutnya tidak jalan; '
        + 'submit yang sudah terkirim tetap diverifikasi.');
    });
    row.appendChild(els.stop);
    panel.appendChild(row);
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
        + ' • percobaan ' + attemptsText(status),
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

  var getTurnstileToken = createTurnstileGetter({});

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

  function startTest() {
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
    log('Mulai Tes 4 + rotasi (mesin API, maks 5 submit)…');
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
    }, { maxSubmits: 5, allowRotate: true });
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
          + ' • rotasi ' + (summary.rotated ? '1x ok' : 'tidak')
          + ' • percobaan ' + (summary.attempts == null
            ? '-' : summary.attempts) + '/4'
          + ' • pool ' + (summary.pool || '-'),
        'Berhenti — tahap tes 4 + rotasi selesai.'
      ]);
      log('Selesai Tes 4 + rotasi.');
      return refreshHeader();
    }).catch(function (err) {
      log('Berhenti: ' + sanitizeMsg(err && err.message));
    }).then(function () {
      running = false;
      if (els.start && isVideoPage) els.start.disabled = false;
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
    reportDiag('panel terpasang', 'Helper v5');
    log(isVideoPage
      ? 'Di video.a2e.ai — siap Tes 4 + rotasi.'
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
          'Tes terakhir: ' + (state.last.name || '-'),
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
