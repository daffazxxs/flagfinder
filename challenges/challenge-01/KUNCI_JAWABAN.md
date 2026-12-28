# Kunci Jawaban — "Log yang Terlalu Jujur"

## Flag
`LKS{b4s3_64_d1_l0g_1tu_p3nt1ng}`

## Cara Solusi (Manual)

1. Buka `artefak/access.log`.
2. Temukan request mencurigakan dari IP `10.0.0.77`:
   ```text
   GET /admin.php?debug=TEtTe2I0czNfNjRfZDFfbDBnXzF0dV9wM250MW5nfQ== HTTP/1.1
   ```
3. Nilai parameter `debug` terlihat seperti Base64.
4. Decode Base64:
   ```bash
   echo 'TEtTe2I0czNfNjRfZDFfbDBnXzF0dV9wM250MW5nfQ==' | base64 -d
   ```
   Hasil:
   ```text
   LKS{b4s3_64_d1_l0g_1tu_p3nt1ng}
   ```

## Cara Solusi (dengan flagfinder)

Dari folder proyek `flagfinder/`:

```bash
python3 -m flagfinder challenges/challenge-01/artefak
```

Output yang diharapkan menampilkan temuan:
- `LKS{b4s3_64_d1_l0g_1tu_p3nt1ng}` (decoded dari base64) pada `access.log`.

## Poin Pembelajaran
- Log web bisa membocorkan data sensitif lewat parameter URL.
- Encoding (Base64) bukan enkripsi; data mudah dikembalikan.
- Saat incident response, periksa parameter mencurigakan, IP anomali, dan endpoint sensitif (`/admin.php`, `debug`).
