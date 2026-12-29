# Dokumentasi flagfinder

Dokumentasi penggunaan **flagfinder v2.0.1** — tool Python untuk membantu mencari flag CTF/LKS dari file, folder, arsip, biner, dokumen, database, dan PCAP.

Tool ini bisa dipakai untuk **LKS Cyber Security** maupun **Capture The Flag (CTF)** (jeopardy, latihan, dan kompetisi).

> Gunakan hanya untuk CTF, lab, latihan, atau sistem yang memang Anda miliki / punya izin tertulis untuk diuji.

---

## 1. Ringkasan

`flagfinder` melakukan triase cepat saat lomba/latihan LKS Cyber Security dengan cara:

- memindai file atau folder target (rekursif),
- mengekstrak teks/string dari berbagai format,
- mencoba mendecode data yang ter-encode,
- mencocokkan hasilnya dengan pola flag,
- menampilkan temuan beserta sumber/konteksnya.

Cocok untuk:
- **LKS Cyber Security** (forensik, web log, file artefak, dll.)
- **Capture The Flag / CTF** (jeopardy: forensik, misc, crypto ringan, reverse dasar, web artefak, pcap, dll.)

Tool ini bersifat **pembantu triase** (heuristik), bukan pengganti analisis manual.

---

## 2. Kebutuhan

- Python **3.10+** (disarankan 3.11/3.12)
- Tidak ada dependency wajib (cukup Python standar/library stdlib)

### Dependency opsional

Digunakan untuk fitur tambahan:

- `pypdf` — ekstrak teks PDF
- `Pillow` — baca metadata/EXIF gambar

Install opsional:

```bash
pip install -r requirements.txt
# atau
pip install -e ".[full]"
```

Tanpa dependency opsional, tool tetap berjalan (fitur PDF/EXIF dilewati).

---

## 3. Instalasi / Menjalankan

Tidak wajib install. Dari folder proyek:

```bash
# Jalankan sebagai modul
python3 -m flagfinder <target>

# Atau lewat wrapper
python3 flagfinder.py <target>
```

### Install sebagai command (opsional)

```bash
pip install -e .
flagfinder <target>
```

Cek versi:

```bash
python3 -m flagfinder --version
```

---

## 4. Cara Pakai Dasar

### Scan folder challenge

```bash
python3 -m flagfinder ./challenge
```

### Scan satu file

```bash
python3 -m flagfinder dump.bin
```

### Scan beberapa target sekaligus

```bash
python3 -m flagfinder file1.txt folder/ dump.pcap evidence.db
```

### Baca dari stdin

```bash
strings binary.bin | python3 -m flagfinder -
cat access.log | python3 -m flagfinder -
```

### Simpan hasil ke JSON

```bash
python3 -m flagfinder ./challenge --json hasil.json
```

---

## 5. Opsi CLI

| Opsi | Fungsi | Contoh |
|---|---|---|
| `target ...` | Satu atau lebih file/folder yang dipindai (`-` untuk stdin) | `flagfinder . file.txt` |
| `-p, --pattern REGEX` | Tambah pola flag kustom (bisa dipakai berulang) | `-p 'KKN\{[^}]+\}'` |
| `--loose` | Mode longgar: cocokkan pola umum `KATA{...}` | `--loose` |
| `-e, --ext EXT` | Filter ekstensi file (bisa berulang / dipisah koma) | `-e txt,log -e pcap` |
| `--max-size MB` | Batas ukuran file yang dipindai (default: 20 MB) | `--max-size 50` |
| `--no-decode` | Matikan decode otomatis | `--no-decode` |
| `--decode-depth N` | Kedalaman decode berlapis, 1-5 (default: 3) | `--decode-depth 3` |
| `--deep` | Mode scan lebih dalam (lebih banyak kandidat decode, depth minimal 4) | `--deep` |
| `--hidden` | Ikut scan file/folder tersembunyi (diawali `.`) | `--hidden` |
| `--json FILE` | Simpan hasil ke file JSON | `--json hasil.json` |
| `--no-color` | Matikan warna output | `--no-color` |
| `-q, --quiet` | Hanya tampilkan temuan; ringkasan ke stderr | `-q` |
| `--list-patterns` | Tampilkan pola default lalu keluar | `--list-patterns` |
| `--version` | Tampilkan versi | `--version` |
| `-h, --help` | Tampilkan bantuan | `--help` |

---

## 6. Pola Flag

### Pola default

Secara default tool mencari format flag yang umum dipakai CTF/LKS, antara lain:

- `flag{...}`
- `ctf{...}`
- `lks{...}`, `lkss{...}`, `lksit{...}`
- `picoCTF{...}`, `HTB{...}`, `THM{...}`, `DUCTF{...}`
- `gemastik{...}`, `hacktoday{...}`, `jctf{...}`, `ctfr{...}`
- `compfest{...}`, `findit{...}`, `ara...{...}`, `hology{...}`, `ifest{...}`
- `techcomfest{...}`, `slashroot{...}`

Pencocokan bersifat **case-insensitive** (mis. `LKS{...}` dan `lks{...}` sama-sama terdeteksi).

Lihat daftar lengkap:

```bash
python3 -m flagfinder --list-patterns
```

### Pola kustom

Jika panitia memakai format khusus, tambahkan dengan `-p` (bisa lebih dari satu):

```bash
python3 -m flagfinder ./challenge -p 'KKN\{[^}]+\}' -p 'MYFLAG\{[^}]+\}'
```

Catatan: pola menggunakan sintaks **regex Python**. Kurung kurawal pada format flag perlu di-escape (`\{` dan `\}`).

### Mode longgar (`--loose`)

Mode ini menambah pola umum:

```text
[A-Za-z][A-Za-z0-9_]{1,30}\{[^{}\n]{3,200}\}
```

Artinya: mencocokkan bentuk umum `KATA{...}`.

Gunakan bila format flag tidak diketahui. Jika hasil terlalu banyak/noisy, matikan `--loose` dan pakai pola spesifik.

---

## 7. Format File yang Didukung

Tool membaca file sebagai bytes lalu mengekstrak sesuai jenisnya.

### Teks & biner
- Teks biasa (UTF-8 / Latin-1)
- File biner umum: ekstraksi *printable strings* ASCII
- *Strings* UTF-16LE (berguna untuk binary Windows)

### Arsip / kompresi
- Arsip: `.zip`, `.jar`, `.apk`, `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`
- Kompresi tunggal: `.gz`, `.bz2`, `.xz`
- Kedalaman arsip: **2 level** (aman untuk arsip di dalam arsip)

### Dokumen (berbasis ZIP)
- Office/OpenDocument/ebook: `.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm`, `.pptm`, `.odt`, `.ods`, `.odp`, `.epub`
- Lainnya berbasis ZIP: `.ipa`, `.whl`, `.xpi`

### Forensik / data
- **SQLite**: `.db`, `.sqlite`, `.sqlite3`, `.db3` (juga deteksi magic header `SQLite format 3`)  
  Yang dibaca: nama tabel, schema, kolom, dan baris.
- **PCAP** (`.pcap`): ekstraksi payload/string paket (parser libpcap sederhana).  
  Catatan: **PCAPNG** belum diparse secara struktural, tetapi tetap discan lewat ekstraksi strings.

### PDF & gambar (opsional)
- PDF: ekstrak teks per halaman (butuh `pypdf` / `PyPDF2`)
- Gambar (`.png`, `.jpg`, `.jpeg`, `.gif`, `.bmp`, `.tif`, `.tiff`, `.webp`): metadata/EXIF (butuh `Pillow`)

### Nama file
- Nama file juga discan. Jika flag ada di nama file, akan muncul dengan sumber `[filename]`.

---

## 8. Decode Otomatis

Saat mode decode aktif (default), flagfinder mencoba mendecode token/konten yang mencurigakan lalu mencocokkan ulang dengan pola flag.

Decode yang didukung:

- Base64 / Base64 URL-safe
- Base32
- Base58
- Base85 / Ascii85
- Hex (termasuk variasi dengan spasi/pemisah/`0x`)
- Hex escape (`\xNN...`)
- Unicode escape (`\uNNNN...`)
- Octal escape (`\NNN...`)
- URL encoding (`%xx`, `+`)
- ROT13
- ROT47
- Caesar brute force (semua shift, hasil yang mirip flag)
- Atbash
- XOR single-byte (bruteforce key 0x01-0xff untuk token hex/base64, hasil yang mirip flag)
- Reverse string
- Binary (`01001100...`)
- Morse code

### Decode berlapis

Default `--decode-depth 3` (maksimum 5). Berguna untuk kasus seperti:

- Base64 di dalam Base64
- Base64 lalu hasilnya ROT13/URL-encoded

Contoh:

```bash
python3 -m flagfinder ./challenge --decode-depth 3
```

### Menonaktifkan decode

Jika ingin scan cepat hanya teks mentah:

```bash
python3 -m flagfinder ./challenge --no-decode
```

---

## 9. Contoh Output

Contoh output terminal:

```text
== flagfinder ==
Target : ./challenge
Scan   : 3 file(s)

[FILE] challenge/access.log
  + LKS{b4s3_64_d1_l0g_1tu_p3nt1ng} (base64)
    source: challenge/access.log
    ctx: LKS{b4s3_64_d1_l0g_1tu_p3nt1ng} (decoded from base64)

Selesai: 1 temuan dari 1 file (3 file dipindai, 0 error).
```

Keterangan:

- **`+ FLAG{...}`**: flag yang ditemukan.
- **`(base64)` / `(hex>...)`**: rantai decode yang menghasilkan flag.
- **`source`**: asal temuan (file, member arsip, filename, string biner, tabel sqlite, dll).
- **`ctx`**: konteks sekitar temuan (dipotong agar mudah dibaca).

Mode tenang (hanya temuan):

```bash
python3 -m flagfinder ./challenge -q
```

---

## 10. Format Output JSON

Simpan hasil untuk dokumentasi/laporan:

```bash
python3 -m flagfinder ./challenge --json hasil.json
```

Struktur JSON:

```json
{
  "tool": "flagfinder",
  "version": "2.0.1",
  "stats": {
    "target": "./challenge",
    "files_scanned": 3,
    "files_with_matches": 1,
    "matches": 1,
    "errors": 0
  },
  "matches": [
    {
      "file": "challenge/access.log",
      "source": "challenge/access.log",
      "flag": "LKS{...}",
      "pattern": "lks\\{[^{}\\n]{1,200}\\}",
      "encoding": "base64",
      "context": "..."
    }
  ]
}
```

Field penting pada `matches`:

- `file`: file asal temuan
- `source`: sumber ekstraksi lebih spesifik (mis. member arsip / filename / strings / sqlite row)
- `flag`: flag yang ditemukan
- `encoding`: `plain` atau rantai decode (contoh `base64`, `base64>rot13`, `xor(0x13)`)
- `context`: potongan konteks

---

## 11. Contoh Skenario LKS / CTF

### 1) Log/web request berisi Base64

```bash
python3 -m flagfinder ./artefak
```

### 2) Panitia memberi format flag khusus

```bash
python3 -m flagfinder ./artefak -p 'LKS\{[^}]+\}'
```

### 3) Flag disembunyikan berlapis (base64 -> base64 / base64 -> rot13)

```bash
python3 -m flagfinder ./artefak --decode-depth 3
```

### 4) Dump biner / memory / executable

```bash
python3 -m flagfinder memory.dmp
```

### 5) Artefak database SQLite

```bash
python3 -m flagfinder evidence.db
```

### 6) Capture jaringan PCAP

```bash
python3 -m flagfinder capture.pcap
```

### 7) Hanya file tertentu

```bash
python3 -m flagfinder ./artefak -e log,txt,pcap,db
```

### 8) Simpan bukti untuk laporan

```bash
python3 -m flagfinder ./artefak --json bukti.json --no-color > temuan.txt
```

---

## 12. Batasan

- Decode bersifat heuristik, bukan brute force semua kemungkinan encoding kompleks.
- Arsip dibaca sampai kedalaman 3 level.
- File lebih besar dari `--max-size` (default 20 MB) akan dilewati.
- PCAP diparse secara sederhana (libpcap); PCAPNG belum diparse struktural (tetap dicoba lewat strings).
- SQLite dibaca read-only best-effort; jika file rusak/terkunci, hasil bisa terbatas.
- Tool ini tidak menggantikan analisis lanjutan dengan `strings`, `binwalk`, `wireshark`, `exiftool`, `ghidra`, dsb.

---

## 13. Troubleshooting

### Tidak ada flag ditemukan
- Pastikan format flag benar. Coba tambahkan pola custom `-p`.
- Coba mode `--loose`.
- Coba naikkan `--decode-depth` (mis. 3).
- Pastikan file tidak lebih besar dari `--max-size`.
- Untuk forensik biner/pcap, lanjutkan analisis manual dengan tool khusus.

### Terlalu banyak hasil (noise)
- Jangan gunakan `--loose`.
- Gunakan pola yang lebih spesifik (`-p 'LKS\{[^}]+\}'`).
- Batasi ekstensi dengan `-e`.

### PDF/EXIF tidak terbaca
- Install dependency opsional:

```bash
pip install -r requirements.txt
```

### Scan dibatalkan
- Tekan `Ctrl+C` untuk menghentikan scan dengan aman.

---

## 14. Struktur Kode

```text
flagfinder/
  flagfinder.py          # wrapper: python3 flagfinder.py
  pyproject.toml         # metadata/install command
  README.md              # ringkasan
  DOKUMENTASI.md         # dokumentasi lengkap
  requirements.txt       # dependency opsional
  flagfinder/
    __init__.py          # versi
    __main__.py          # entry: python -m flagfinder
    cli.py               # argumen CLI
    scanner.py           # scan file/folder/bytes + matching
    extractors.py        # ekstraksi teks/strings/arsip/pdf/exif/sqlite/pcap
    decoders.py          # decode base64/hex/rot13/xor/dsb
    patterns.py          # pola flag default
    reporter.py          # output terminal & JSON
```

---

## 15. Etika Penggunaan

Gunakan `flagfinder` untuk:
- latihan CTF/LKS,
- analisis artefak lab,
- investigasi pada sistem yang Anda miliki atau memiliki izin.

Jangan gunakan untuk mengakses/menganalisis sistem tanpa izin.
