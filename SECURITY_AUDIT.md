# 🔐 Security Audit — WireWeave

**Commit yang direview:** `c19655f` · **Skala:** ±8.000 baris TypeScript
**Status build:** Frontend build ✅ · `tsc --noEmit` ✅
**Metode:** Review statis kode + satu uji runtime (replika sandbox JS). Poin bertanda *("belum diuji")* disimpulkan dari membaca kode saja, belum diverifikasi ke Postgres sungguhan.

## Ringkasan Eksekutif

Arsitektur dasarnya **cukup rapi**: query dibatasi per user, secret vault pakai AES-256-GCM, token disimpan sebagai hash, dan SQL memakai parameter binding.

Namun ada **satu celah kritis** yang membuat sistem ini **belum layak dijalankan publik selama registrasi masih terbuka**: kode user dieksekusi lewat `node:vm` yang bukan sandbox keamanan, dikombinasikan dengan registrasi terbuka yang otomatis memberi role `admin`. Akibatnya siapa pun bisa mendapat RCE dan membaca seluruh secret.

| Severitas | Jumlah | Dapat dieksploitasi tanpa akses khusus |
|-----------|:------:|:--------------------------------------:|
| 🔴 Kritis | 2 | Ya (RCE + SQL) |
| 🟠 Tinggi | 4 | Ya |
| 🟡 Sedang | 7 | Sebagian |

**Rekomendasi:** jangan publikasikan sampai poin **#1** (dan idealnya #2–#4) ditutup.

---

## 🔴 Kritis

### 1. RCE lewat node JavaScript, Condition, dan Alert

**Lokasi:** `src/server/engine.ts:173-210, 556, 573`
**Dampak:** Eksekusi perintah arbitrer di server (RCE) → akses ke seluruh secret env & credential semua user.

`node:vm` **bukan** sandbox keamanan. Objek host (`Object`, `Array`, dst.) dioper langsung dari konteks utama, sehingga `Object.constructor('return process')()` memberi akses ke `process`. Saya buktikan dengan replika fungsi `runSandboxedJs`: `execSync('id')` berhasil jalan dan mengembalikan `uid=0(root)`.

**Jalur serangan (terbuka bagi siapa saja):**
1. Registrasi terbuka; semua user baru otomatis `role: 'admin'` (`server.ts:184`).
2. Penyerang membuat workflow berisi node JS lalu menjalankannya.
3. Membaca `VAULT_ENCRYPTION_KEY`, `PGPASSWORD`, `GEMINI_API_KEY` → mendekripsi credential **semua user**.

**Perbaikan:**
- Jalankan kode user di isolate sungguhan (`isolated-vm`) **atau** proses/container terpisah tanpa env dan tanpa akses jaringan.
- Ekspresi Condition/Alert: gunakan evaluator ekspresi yang aman, bukan template `return Boolean(${expr})`.

---

### 2. Pembatasan SQL workspace hanya berbasis regex (bisa dilewati)

**Lokasi:** `engine.ts:331-372` · **Status:** disimpulkan dari baca kode, belum diuji ke Postgres sungguhan.
**Dampak:** Modifikasi data lintas-user (termasuk hash password) & penyerangan Postgres internal.

**Celah:**
- Regex blocklist bisa dilewati via unicode escape, mis. `U&"\0075sers"` untuk `users`.
- Transaksi `BEGIN READ WRITE`; kata `update`/`delete`/`insert` tidak diblokir → `WITH x AS (UPDATE ...)` bisa mengubah tabel user lain.
- Query tanpa `{{ }}` memakai simple protocol node-pg → multi-statement (`select 1; delete ...`) ikut tereksekusi.

**Perbaikan:**
- Role DB terpisah, hak **hanya-baca**, plus Row-Level Security per `user_id`.
- Paksa `BEGIN READ ONLY`.
- Jangan andalkan regex sebagai kontrol keamanan.

---

## 🟠 Tinggi

### 3. Perlindungan SSRF bisa dilewati

**Lokasi:** `auth.ts:186`, `server.ts:725`, `engine.ts:84-102`
**Dampak:** Scan host/port internal & akses metadata cloud (`169.254.169.254`).

- `fetch` default mengikuti redirect → URL publik bisa me-redirect ke alamat metadata cloud.
- DNS di-resolve dua kali (saat cek & saat fetch) → rentan **DNS rebinding**.
- Cek IPv6 belum lengkap (`::ffff:7f00:1`, `64:ff9b::`).
- Jika DNS gagal, cek dianggap lolos (`auth.ts:186`).
- Datasource SQL eksternal tidak dicek sama sekali (`server.ts:725`, `engine.ts:84-102`).

**Perbaikan:** `redirect: 'manual'` + pin IP hasil resolve lewat undici `Agent` dengan `lookup` kustom. Tambahkan cek datasource eksternal.

---

### 4. `VAULT_ENCRYPTION_KEY` kosong → diam-diam pakai key acak

**Lokasi:** `crypto.ts:3`
**Dampak:** Setelah restart, semua credential tidak bisa didekripsi lagi (data loss permanen).

**Perbaikan:** Di production, gagalkan startup bila key tidak diisi.

---

### 5. Tidak ada rate limit di endpoint sensitif

**Lokasi:** login, register, `/api/triggers/:slug`
**Dampak:** Brute-force credential & DoS.

Endpoint webhook `/api/triggers/:slug` tidak butuh login, melakukan full-scan semua workflow webhook per request, dan menunggu workflow selesai (padahal membalas `202`) — mudah dijadikan target DoS.

**Perbaikan:** Tambah rate limit per-IP/per-endpoint; buat webhook async (kembalikan `202` tanpa menunggu selesai).

---

### 6. Input `PUT /api/workflows/:id` dan `/run` tidak divalidasi

**Lokasi:** route workflows
**Dampak:** Data tidak valid/berbahaya tersimpan & dieksekusi apa adanya.

`nodes`, `triggerConfig`, `triggerType` disimpan tanpa schema.

**Perbaikan:** Validasi dengan Zod schema sebelum diproses.

---

## 🟡 Sedang / Kualitas

| # | Temuan | Lokasi | Perbaikan |
|---|--------|--------|-----------|
| 7 | Cache node tidak pernah dibersihkan; key berisi JSON input → memori membengkak | `engine.ts:23` | Tambah eviksi/TTL (LRU) |
| 8 | Timezone trigger schedule diabaikan; cron jalan dobel bila multi-replica | `scheduler.ts:33` | Hormati TZ; gunakan lock/leader election |
| 9 | TLS ke DB pakai `rejectUnauthorized: false` (sertifikat tak diverifikasi) | `db/index.ts:21`, pool eksternal | Verifikasi sertifikat di production |
| 10 | `npm ci` biasa gagal (peer conflict `esbuild ^0.25` vs vite 8 butuh `^0.27`); CI lolos hanya via `--legacy-peer-deps` | `package.json` | Naikkan versi esbuild |
| 11 | `npm audit`: 7 kerentanan (3 high), salah satunya via `socket.io-client`/`engine.io-client` | dependencies | Upgrade / patch |
| 12 | Password minimal hanya 6 karakter; session kedaluwarsa tak pernah dihapus dari DB | auth | Perketat policy; tambahkan pembersihan session |
| 13 | Nama brand belum konsisten — masih ada "WireLogic" di log, judul PDF, prefix S3 | berbagai | Satukan penamaan ke "WireWeave" |

---

## ✅ Praktik yang Sudah Bagus

- Frontend **tidak** memakai `innerHTML`.
- Token disimpan di memori (bukan `localStorage`).
- Akun demo hanya ada di frontend.
- Semua query credential difilter per `userId`.

---

## Langkah Berikutnya

Perbaikan untuk temuan **#1–#4** telah diimplementasikan (lihat commit berikutnya). Temuan **#5–#13** masih terbuka dan direkomendasikan ditindaklanjuti sebelum rilis publik.
