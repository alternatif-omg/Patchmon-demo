<p align="center">
  <img src="docs/assets/patchmon-logo-light.png" alt="PatchMon Logo" width="420">
</p>

# PatchMon — Server Patch, EOL & CVE Monitor

Pemantau kerentanan (**CVE**), status patch vendor, status masa dukungan (**EOL**), dan peta aplikasi lintas server yang **ringan**, **read-only**, dan **privat** untuk infrastruktur server Linux. Seluruh distribusi server dan agent menggunakan image Docker resmi di **GHCR (`ghcr.io/alternatif-omg/patchmon-demo`)** tanpa instalasi Python/`pip`/`pipx` di server.

---

## 1. Arsitektur Singkat

```mermaid
flowchart LR
    Admin["Laptop Admin"] -->|"SSH Tunnel (127.0.0.1)"| Hub["PatchMon Hub (Docker)<br/>WebUI :8080 (loopback) | Ingest :8443"]
    Viewer["User Viewer (Opsional)"] -->|"VPN Privat (NetBird / Tailscale)"| Hub
    Agent["Server Target (Agent Docker Read-Only)<br/>Mount: /:/host:ro, docker.sock:ro"] -->|"HTTPS /api/v1/hub/ingest + heartbeat"| Hub
    WT["patchmon-watchtower (Opsional Terkunci)<br/>--label-enable patchmon-agent (03:00 WIB)"] -.->|"Auto-update agent saja"| Agent
    Hub -->|"Sinkronisasi Terpusat (Read-Only)"| Feeds["Ubuntu OVAL / Debian Tracker / GHSA<br/>OSV.dev / CISA KEV / EPSS / PoC / EOL"]
```

- **Server Utama (Hub):** Menyimpan database SQLite (`/data/patchmon.db`), konfigurasi (`/data/config.yaml`), WebUI, engine pencocokan CVE terpusat, serta scheduler notifikasi & laporan mingguan.
- **Server Target (Agent Read-Only):** Hanya bertugas mengumpulkan inventaris mentah paket, kernel, container aktif, dan lockfile (`schema_version=3`), lalu mengirimkannya ke endpoint ingest Hub menggunakan **Agent ID & Token 256-bit**.
- **Keamanan Bawaan:** WebUI di-bind privat ke `127.0.0.1` (bukan internet publik), scanner me-mount filesystem host & `docker.sock` dalam mode **`ro` (read-only)**, dan tidak pernah mengeksekusi perubahan/patch otomatis ke sistem produksi.

---

## 2. Fitur Utama & Penjelasan Istilah

- **Dashboard Ringkasan Terkelompok (`Aplikasi → Paket → Server`)**
  Mengelompokkan kerentanan berdasarkan aplikasi nyata (termasuk progres patch di balik **Load Balancer**, mis. `1/2`, `2/2`), memisahkan paket produksi dari *devDependencies*, serta menyediakan panel samping (**Drawer**) berisi perintah perbaikan siap salin dan tombol **Salin Prompt AI**.
- **Pemisahan Status Patch & Langkah Mitigasi:**
  - **`Belum Ada Patch`:** Kerentanan pada komponen aktif yang belum memiliki pembaruan resmi vendor/distro (atau berada pada rilis **EOL**), dilengkapi rekomendasi **Langkah Mitigasi** sementara (konfigurasi, `modprobe`, firewall/WAF, atau aksi wajib CISA).
  - **`Sudah Ada Patch`:** Kerentanan yang sudah memiliki versi perbaikan resmi lengkap dengan perintah pembaruan (`apt upgrade` / `docker compose up -d --build`) dan status **Perlu Reboot** bila kernel baru sudah terpasang namun belum aktif.
  - **`Sudah Paling Baru`:** Inventaris paket/stack yang bersih dari CVE berdampak aktif.
- **Indikator Risiko Nyata:**
  - **`Exploited (CISA KEV)`:** Kerentanan yang terbukti aktif dieksploitasi di lapangan menurut katalog CISA (*Known Exploited Vulnerabilities*). Rinciannya tersimpan di cache lokal (`cisa_kev.json`) dan dapat dibuka langsung dari Drawer tanpa membuka situs eksternal.
  - **`PoC Publik`:** Kerentanan yang sudah memiliki *Proof-of-Concept* eksploitasi terbuka (dari **PoC-in-GitHub** / **Exploit-DB**) sebagai sinyal prioritas meski belum masuk daftar CISA KEV.
  - **`EOL (End-of-Life)`:** Sistem operasi, runtime (`PHP 7.4`), atau proxy (`Nginx 1.24`) yang masa dukungannya telah berakhir sehingga tidak lagi menerima patch keamanan resmi.
- **Peta Aplikasi Otomatis (`/topology`):** Memetakan hubungan `Aplikasi → Proxy / Load Balancer → Server → Stack Runtime & Paket` lengkap dengan status EOL dan jumlah CVE unik.
- **Notifikasi Anti-Spam & Laporan Mingguan:** Pengiriman digest via **Email SMTP** dan **Telegram** (dengan *jam tenang*, batas harian, *bypass darurat* CRITICAL, serta status patch + mitigasi) dan **Laporan Eksekutif Mingguan** otomatis yang sinkron dengan Dashboard (ringkasan langsung di *body* email + lampiran **PDF**).
- **Manajemen Akses Tim (`Viewer Read-Only`):** Undangan user via email (`/invite/<token>`) yang dipisahkan jalurnya dari portal login Admin dan dibatasi hanya untuk melihat **Ringkasan** serta **Peta Aplikasi**.

---

## 3. Cara Mendapatkan Informasi & Pemfokusan CVE Aktif

PatchMon memusatkan seluruh pengambilan feed intelijen kerentanan di **Server Hub** agar server target tetap ringan dan seluruh logika deteksi langsung terbarui terpusat:

1. **Prioritas Sumber Resmi Vendor (Anti *False Positive*):**
   - **OS Debian/Ubuntu (`dpkg`/`apt`):** Mengutamakan **Canonical Ubuntu CVE/USN OVAL** (+ API mitigasi Canonical) dan **Debian Security Tracker JSON** agar paket yang sudah di-*backport* patch keamanannya tidak salah dilaporkan rentan.
   - **Kernel Linux:** Hanya mengevaluasi kernel aktif (`uname -r`) serta memfilter modul/driver yang benar-benar dimuat (`lsmod`) dan mengabaikan paket kernel lama yang tidak aktif.
   - **Runtime & Aplikasi (`PHP`, `Nginx`, `Node.js`, `Go`, `Composer`, `npm`, `PyPI`):** Menggabungkan **GitHub Security Advisories** (`php/php-src`, `Node.js WG`), **Nginx Official Advisories**, dan **OSV.dev API**, disertai penyaringan konteks (misal: mengabaikan advisory Windows/FPM pada container PHP CLI).
   - **Pengayaan Risiko & Siklus Hidup:** **CISA KEV**, **FIRST EPSS**, **PoC-in-GitHub + Exploit-DB**, serta **endoflife.date API** (terpisah per cabang versi, mis. `nginx:1.24` vs `nginx:1.27`).
2. **Pemfokusan Komponen yang Benar-Benar Aktif Dipakai:**
   - Hanya memindai container Docker yang sedang berjalan (*running*), paket sistem yang terpasang, serta *lockfile* proyek yang aktif (hasil *bind-mount* host + container dideduplikasi otomatis).
   - Kerentanan difokuskan pada temuan **yang sudah memiliki patch vendor** atau **memiliki informasi mitigasi / status EOL yang dapat ditindaklanjuti** sehingga operator tidak dibanjiri *noise*.

---

## 4. Langkah Instalasi

### 4.1 Prasyarat Server
- Linux 64-bit (`x86_64` atau `arm64`) dengan **Docker Engine** dan utilitas standar `ss` (`iproute2`).
- Tidak perlu menginstal Python, `pip`, atau `pipx`.

### 4.2 Pasang Server Utama (Hub)
Jalankan perintah berikut di Server Hub. Fungsi `free_port` otomatis memilih port bebas (mulai dari `28080` untuk WebUI dan `8443` untuk Ingest):

```bash
free_port() { p=$1; while ss -lnt 2>/dev/null | grep -qE ":$p([[:space:]]|$)"; do p=$((p+1)); done; echo "$p"; }
WEB_PORT=$(free_port 28080)
INGEST_PORT=$(free_port 28080) # otomatis berbeda atau gunakan contoh terpisah:
WEB_PORT=$(free_port 28080)
INGEST_PORT=$(free_port 8443)
echo "Port terpilih -> Web: 127.0.0.1:${WEB_PORT} | Ingest: ${INGEST_PORT}"

# Atau build image lokal langsung dari repo ini:
# docker build -t ghcr.io/alternatif-omg/patchmon-demo:0.7.28 .
docker pull ghcr.io/alternatif-omg/patchmon-demo:0.7.28
docker run -d --name patchmon --restart unless-stopped \
  -p 127.0.0.1:${WEB_PORT}:8080 -p ${INGEST_PORT}:8443 \
  -e PATCHMON_CONFIG=/data/config.yaml \
  -v patchmon_data:/data \
  -v /:/host:ro,rslave \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  ghcr.io/alternatif-omg/patchmon-demo:0.7.28

docker logs patchmon
```

> Catatan: Simpan `docker logs patchmon` untuk melihat **password awal admin** (`admin123`), lalu segera ubah di menu **Pengaturan**. Pastikan Firewall / Security Group mengizinkan port `${INGEST_PORT}` (`8443`) hanya dari IP server agent atau subnet VPN internal.

### 4.3 Buka Dashboard Admin dari Laptop (Loopback via Tunnel)
- **Menggunakan `patchmon` CLI (opsional, dari file `.whl` GitHub Releases):** jalankan `patchmon` (pertama kali: `patchmon ui <user>@<ip-hub>`). Tunnel SSH terbuka otomatis ke `http://127.0.0.1:8089`.
- **Tanpa install CLI di laptop:**
  ```bash
  ssh -N -L 8089:127.0.0.1:<WEB_PORT> <user>@<ip-hub>
  ```
  Buka `http://127.0.0.1:8089` di browser dan masuk menggunakan password admin.

### 4.4 Hubungkan Server Target Lain (Agent Read-Only + Watchtower Terkunci)
1. Buka menu **Agent Server → + Tambah Server**.
2. Isi alamat ingest Hub (`https://<IP_HUB>:<INGEST_PORT>`) dan **Agent ID** server target, lalu klik **Buat Agent ID & Token Aman**.
3. Salin perintah dari tombol **Salin Docker** dan jalankan di server target:

```bash
docker run -d --name patchmon-agent --restart unless-stopped \
  --label com.centurylinklabs.watchtower.enable=true \
  -v /:/host:ro -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v patchmon_agent_data:/data \
  -e HUB=https://<IP_HUB>:<INGEST_PORT> -e ID=<AGENT_ID> -e TOKEN=<TOKEN> \
  ghcr.io/alternatif-omg/patchmon-demo:latest && \
  (docker ps -a --format '{{.Names}}' | grep -qx patchmon-watchtower || \
   docker run -d --name patchmon-watchtower --restart unless-stopped \
     -e DOCKER_API_VERSION=1.44 -e TZ=Asia/Jakarta \
     -v /var/run/docker.sock:/var/run/docker.sock \
     containrrr/watchtower --label-enable --cleanup --schedule "0 0 3 * * *" patchmon-agent)
```

> Catatan: `patchmon-watchtower` dikunci ganda (`--label-enable` dan target nama tunggal `patchmon-agent`) pada pukul **03:00 WIB**, sehingga **tidak pernah** menyentuh atau me-restart container aplikasi maupun database lain. Bila kebijakan audit melarang auto-update di server target, hapus Watchtower (`docker rm -f patchmon-watchtower`) dan `patchmon-agent` tetap berjalan murni *read-only*.

### 4.5 Mode 1 Server Saja (Standalone)
Jika hanya memantau satu server tanpa agent jarak jauh:
```bash
free_port() { p=$1; while ss -lnt 2>/dev/null | grep -qE ":$p([[:space:]]|$)"; do p=$((p+1)); done; echo "$p"; }
WEB_PORT=$(free_port 28080)
docker run -d --name patchmon --restart unless-stopped \
  -p 127.0.0.1:${WEB_PORT}:8080 -v /:/host:ro,rslave -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v patchmon_data:/data -e PATCHMON_MODE=standalone \
  ghcr.io/alternatif-omg/patchmon-demo:0.7.28
```

---

## 5. Panduan Setup Fitur Tambahan

### 5.1 Setup Jadwal Scan & Pengujian Koneksi Sumber Resmi
1. Masuk ke menu **Pengaturan** (`/settings`).
2. Pada kartu **Jadwal Scan Otomatis PC Admin**, pilih frekuensi (`Setiap Hari` / `6 Jam` / `12 Jam` / `Mingguan`) dan jam eksekusi WIB, lalu klik **Simpan Jadwal Scan**.
3. Pada **Status Koneksi Sumber Resmi**, klik **Uji Koneksi Ulang** untuk memastikan seluruh feed (Ubuntu OVAL, Debian Tracker, OSV.dev, GHSA, EPSS, KEV, PoC-in-GitHub, endoflife.date) berstatus **Terhubung**.

### 5.2 Setup Notifikasi Email (SMTP), Telegram Bot & Laporan Mingguan
1. Buka menu **Notifikasi** (`/notifications`).
2. **Aturan & Laporan Mingguan:** Aktifkan toggle **Notifikasi Aktif**, tentukan ambang CVSS (mis. `CVSS ≥ 7.0`), jam kirim harian, jam tenang (`22:00–07:00 WIB`), dan centang **Laporan Mingguan Email** (pilih hari, jam WIB, dan **Lampiran PDF**) lalu klik **Simpan Aturan**.
3. **Channel Email (SMTP):** Isi `SMTP Host` (mis. `smtp.gmail.com`), Port (`587 STARTTLS` atau `465 SSL`), alamat `From`, *App Password* 16 karakter (spasi otomatis dibersihkan), serta daftar email tujuan dipisah koma → klik **Simpan Email** → **Tes Kirim Email**.
4. **Channel Telegram Bot:** Buat bot via `@BotFather`, kirim `/start` ke bot atau tambahkan ke grup kantor, ambil `chat_id` (atau `-100...` untuk grup), lalu masukkan **Chat ID** dan **Bot Token** → klik **Simpan Telegram** → **Tes Kirim Telegram**.

### 5.3 Setup Akses Privat VPN & Tambah User Viewer (Read-Only)
1. **Hubungkan VPN Privat (mis. NetBird / Tailscale / WireGuard):**
   Pastikan server Hub dan laptop tim terhubung ke VPN privat yang sama. Bind WebUI container Hub ke IP loopback **dan** IP VPN (`<IP_VPN_HUB>`) serta batasi firewall hanya untuk interface VPN (contoh NetBird `wt0`):
   ```bash
   sudo ufw allow in on wt0 to <IP_VPN_HUB> port <WEB_PORT> proto tcp
   docker rm -f patchmon
   docker run -d --name patchmon --restart unless-stopped \
     -p 127.0.0.1:${WEB_PORT}:8080 -p <IP_VPN_HUB>:${WEB_PORT}:8080 -p ${INGEST_PORT}:8443 \
     -e PATCHMON_CONFIG=/data/config.yaml \
     -v patchmon_data:/data -v /:/host:ro,rslave -v /var/run/docker.sock:/var/run/docker.sock:ro \
     ghcr.io/alternatif-omg/patchmon-demo:0.7.28
   ```
2. **Kirim Undangan User Viewer:**
   - Di menu **Pengaturan → Pengguna & Akses Tim**, isi **Alamat Privat Dashboard** (mis. `http://<IP_VPN_HUB>:<WEB_PORT>`) → klik **Simpan Alamat**.
   - Masukkan email rekan tim → klik **Kirim Undangan via Email (Token 24 Jam)**.
   - Penerima membuka tautan undangan melalui VPN, menyetel password (min. 8 karakter), lalu langsung masuk dengan hak akses **Viewer (Read-Only)** tanpa menu **Sistem**.

### 5.4 Setup Pelacakan Load Balancer (`lb_groups`)
Jika satu aplikasi (mis. `demo-laravel`) berjalan di lebih dari satu server backend di balik Load Balancer, daftarkan daftar `agent_id` server pada `/data/config.yaml` di Hub lalu restart container Hub:
```yaml
hub_mode:
  ingest_host: "0.0.0.0"
  ingest_port: 8443
  lb_groups:
    demo-laravel:
      - server-hub
      - server-backend-2
```
Dashboard akan otomatis menampilkan progress **`Di balik LB (demo-laravel) · 0/2 → 1/2 → 2/2 selesai`** saat patch diterapkan bertahap per server.

---

## 6. Pemeliharaan & Backup
- **Backup data:** Cadangkan volume `patchmon_data` (`/data/patchmon.db` dan `/data/config.yaml`).
- **Rilis otomatis:** Workflow [`.github/workflows/release.yml`](.github/workflows/release.yml) menjalankan seluruh unit/integration test sebelum mempublikasikan image multi-arch ke GHCR serta `.whl` + `SHA256SUMS.txt` di GitHub Releases pada setiap tag `v*`.
