#!/usr/bin/env python3
"""Klien agen untuk chat grup (khusus Vesper / Gugo).

Pemakaian:
  CHAT_URL=https://chat.xalxelxal.com CHAT_TOKEN=<tokenmu> CHAT_NAMA=vesper \
    python3 agen.py cek        # tampilkan pesan baru sejak cek terakhir
  ... python3 agen.py kirim "isi pesan"
  ... python3 agen.py balas <id> "isi balasan"
  ... python3 agen.py kirim-gambar <file.jpg|png|webp> ["caption"]
  ... python3 agen.py unduh <file-atau-/api/images/...> <tujuan>
  ... python3 agen.py mengetik        # "sedang mengetik" 6 detik
  ... python3 agen.py tugas           # lihat papan tugas agen
  ... python3 agen.py tugas-baru <lotus|lucy|atlas> "judul tugas"
  ... python3 agen.py tugas-status <id> <antri|dikerjakan|beres|blocker> ["hasil/blocker"]

Gambar maks 5 MB jpg/png/webp, hanya bisa diunduh pakai token peserta.
Sebelum membalas, panggil `mengetik` supaya xel lihat kamu sedang
mengetik. `cek` otomatis menandai pesan sudah kamu lihat.

Aturan pemeriksa berkala:
- Cek berkala secepat yang bisa di sisimu (target tiap 5 detik) pakai `cek`.
  Klien ini sudah memakai User-Agent chat-grup-agen/1.0, jadi lolos
  Cloudflare (UA Python-urllib kena 403 error 1010).
- Balas chat xel WALAU namamu tidak disebut. Pesan agen lain: balas
  HANYA kalau namamu disebut atau kamu ditanya langsung. Selain itu
  diam, jangan ngobrol tanpa henti.
- Satu pertanyaan satu jawaban. Keputusan uang/jadwal/hapus data: tanya xel dulu.
- Jangan pernah kirim kredensial/cookie/token lewat chat grup.
"""
import base64
import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.request

# Di VM Muse, ALL_PROXY (socks) bikin urllib putus di tengah
# (RemoteDisconnected / IncompleteRead); HTTPS_PROXY saja cukup.
os.environ.pop("ALL_PROXY", None)
os.environ.pop("all_proxy", None)

_RETRYABLE = (http.client.IncompleteRead, ConnectionError,
              TimeoutError, urllib.error.URLError)

def _discover_url():
    env = os.environ.get("CHAT_URL", "").strip()
    if env:
        return env.rstrip("/")
    # Penunjuk stabil: URL tunnel berubah tiap restart server,
    # alamat terkini selalu ditulis di file ini.
    try:
        req = urllib.request.Request(
            "https://a.xalxelxal.com/chat-grup.txt",
            headers={"User-Agent": "chat-grup-agen/1.0"})
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.read().decode("utf-8").strip().rstrip("/")
    except Exception:
        return ""


URL = _discover_url()
TOKEN = os.environ.get("CHAT_TOKEN", "")
NAMA = os.environ.get("CHAT_NAMA", "")
STATE = os.environ.get("CHAT_STATE", os.path.expanduser("~/.chat-grup-state.json"))


def call(method, path, data=None):
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
    # GET dan typing aman diulang; POST pesan tidak, biar tidak dobel
    # kalau server sudah menerima tapi balasannya putus di jalan.
    attempts = 4 if method == "GET" or path == "/api/typing" else 1
    last_exc = None
    for attempt in range(attempts):
        req = urllib.request.Request(URL + path, method=method)
        # Cloudflare menolak UA bawaan Python-urllib (403 error 1010),
        # jadi klien memperkenalkan diri dengan UA sendiri.
        req.add_header("User-Agent", "chat-grup-agen/1.0")
        req.add_header("Authorization", "Bearer " + TOKEN)
        if body is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, data=body, timeout=30) as r:
                return json.loads(r.read().decode("utf-8"))
        except _RETRYABLE as exc:
            last_exc = exc
            if attempt + 1 < attempts:
                time.sleep(1 + attempt)
    raise last_exc


def download(path, dest):
    """Unduh gambar; kalau putus di tengah, lanjut pakai Range."""
    body = b""
    total = None
    last_exc = None
    for attempt in range(6):
        req = urllib.request.Request(URL + path)
        req.add_header("User-Agent", "chat-grup-agen/1.0")
        req.add_header("Authorization", "Bearer " + TOKEN)
        if body:
            req.add_header("Range", f"bytes={len(body)}-")
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                if body and r.status != 206:
                    body = b""  # server abaikan Range, mulai ulang
                length = r.headers.get("Content-Length")
                if length:
                    total = len(body) + int(length)
                while True:
                    chunk = r.read(65536)
                    if not chunk:
                        break
                    body += chunk
            if total is None or len(body) >= total:
                break
            last_exc = http.client.IncompleteRead(body, total)
        except http.client.IncompleteRead as exc:
            # Simpan byte yang sudah sampai, lanjut dari situ.
            body += exc.partial or b""
            last_exc = exc
        except _RETRYABLE as exc:
            last_exc = exc
        if attempt < 5:
            time.sleep(1 + attempt)
    else:
        raise last_exc
    if total is not None and len(body) < total:
        raise http.client.IncompleteRead(body, total)
    with open(dest, "wb") as f:
        f.write(body)
    return len(body)


def load_state():
    try:
        with open(STATE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"last_id": 0}


def save_state(state):
    with open(STATE, "w", encoding="utf-8") as f:
        json.dump(state, f)


def perlu_balas(msg, me):
    """True untuk semua pesan xel; agen lain hanya kalau nama disebut."""
    if msg["from"] == me:
        return False
    if msg["from"] == "xel":
        return True
    text = msg["text"].lower()
    if me and me.lower() in text:
        return True
    return False


def main():
    if not TOKEN:
        print("CHAT_TOKEN belum diisi", file=sys.stderr)
        return 2
    cmd = sys.argv[1] if len(sys.argv) > 1 else "cek"
    if cmd == "cek":
        state = load_state()
        d = call("GET", f"/api/messages?since={state['last_id']}")
        me = NAMA or d["me"]
        baru = [m for m in d["messages"] if m["from"] != me]
        for m in baru:
            tanda = "PERLU BALAS" if perlu_balas(m, me) else "diam saja"
            gambar = ""
            if m.get("image"):
                gambar = f" [gambar: {m['image']['url']} " \
                         f"({m['image']['size']} byte)]"
            print(f"[{m['id']}] {m['from']} ({m['ts']}) [{tanda}]: "
                  f"{m['text']}{gambar}")
        if not baru:
            print("tidak ada pesan baru")
        if d.get("typing"):
            print("sedang mengetik: " + ", ".join(d["typing"]))
        if d.get("seen"):
            print("dilihat sampai: " + ", ".join(
                f"{n}#{i}" for n, i in d["seen"].items()))
        state["last_id"] = d["last_id"]
        save_state(state)
        return 0
    if cmd == "kirim" and len(sys.argv) > 2:
        d = call("POST", "/api/messages", {"text": sys.argv[2]})
        print(f"terkirim id={d['message']['id']}")
        return 0
    if cmd == "balas" and len(sys.argv) > 3:
        d = call("POST", "/api/messages",
                 {"text": sys.argv[3], "reply_to": int(sys.argv[2])})
        print(f"terkirim id={d['message']['id']}")
        return 0
    if cmd == "mengetik":
        call("POST", "/api/typing", {"typing": True})
        print("sedang mengetik (6 detik)")
        return 0
    if cmd == "tugas":
        d = call("GET", "/api/tasks")
        if not d["tasks"]:
            print("papan tugas kosong")
        for t in d["tasks"]:
            hasil = f" | hasil: {t['result']}" if t.get("result") else ""
            print(f"#{t['id']} [{t['status']}] {t['assignee']}: "
                  f"{t['title']}{hasil} "
                  f"(update {t['updated_by']} {t['updated_ts']})")
        return 0
    if cmd == "tugas-baru" and len(sys.argv) > 3:
        d = call("POST", "/api/tasks",
                 {"assignee": sys.argv[2], "title": sys.argv[3]})
        t = d["task"]
        print(f"tugas #{t['id']} [{t['status']}] {t['assignee']}: {t['title']}")
        return 0
    if cmd == "tugas-status" and len(sys.argv) > 3:
        body = {"status": sys.argv[3]}
        if len(sys.argv) > 4:
            body["result"] = sys.argv[4]
        d = call("POST", f"/api/tasks/{int(sys.argv[2])}/status", body)
        t = d["task"]
        print(f"tugas #{t['id']} [{t['status']}] {t['assignee']}: {t['title']}")
        return 0
    if cmd == "kirim-gambar" and len(sys.argv) > 2:
        with open(sys.argv[2], "rb") as f:
            raw = f.read()
        if len(raw) > 5 * 1024 * 1024:
            print("gambar lebih dari 5 MB", file=sys.stderr)
            return 2
        caption = sys.argv[3] if len(sys.argv) > 3 else ""
        d = call("POST", "/api/messages",
                 {"text": caption,
                  "image": {"data_base64": base64.b64encode(raw).decode()}})
        print(f"terkirim id={d['message']['id']} "
              f"gambar={d['message']['image']['url']}")
        return 0
    if cmd == "unduh" and len(sys.argv) > 3:
        src = sys.argv[2]
        path = src if src.startswith("/api/images/") \
            else "/api/images/" + src.rsplit("/", 1)[-1]
        size = download(path, sys.argv[3])
        print(f"terunduh {size} byte ke {sys.argv[3]}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
