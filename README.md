# MuseKu Desktop

Pengelola akun Muse untuk Windows. Setiap akun memiliki sesi Chromium terisolasi dan dapat ditugaskan profil VPS sendiri; lalu lintas akun berjalan melalui tunnel SSH ke SOCKS5 lokal milik profil tersebut.

## Cara pakai

1. Jalankan `MuseKu-Desktop-<versi>-portable.exe`.
2. Buat profil VPS: host/IP, port SSH, user, lalu kata sandi atau private key.
3. Nyalakan tunnel. Pada koneksi pertama, cocokkan fingerprint host key yang ditampilkan dengan fingerprint VPS Anda, lalu setujui untuk menyimpan pin.
4. Buat akun Muse dan tugaskan profil VPS.
5. Gunakan **Bukti egress** untuk memastikan IP keluar adalah IP VPS, lalu **Buka daftar** atau **Buka Muse**.

Membuka Muse diblokir bila tunnel akun mati. Mode langsung tersedia di Pengaturan, tetapi membuat Muse melihat IP PC Anda.

## Data dan keamanan

- Versi portable menyimpan data di folder `MuseKu-Desktop-data` di sebelah .exe. Jangan bagikan folder ini.
- Kata sandi SSH dan passphrase private key terenkripsi DPAPI Windows.
- Host key SSH dipin setelah konfirmasi pertama; perubahan berikutnya memblokir koneksi.
- SOCKS5 hanya di `127.0.0.1`. Navigasi dibatasi ke domain Muse/Meta melalui HTTPS.
- Tanpa telemetri, server pengembang, lisensi, OTP otomatis, atau persetujuan otomatis.

## Pengembangan

```bash
npm ci
npm test
npm start
npm run dist
```

Lisensi MIT.
