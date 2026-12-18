## MuseKu Desktop v0.1.0

Rilis pertama pengelola akun Muse untuk Windows (x64, portable).

### Fitur
- Profil VPS tanpa batas; setiap akun Muse dapat ditugaskan profil VPS sendiri.
- Banyak tunnel SSH ke SOCKS5 lokal berjalan bersamaan, port lokal dipilih otomatis.
- Sesi Chromium terisolasi per akun; buka halaman pendaftaran dan halaman utama Muse.
- Bukti egress tiga lapis per akun: IP PC, IP tunnel, dan IP sesi jendela Muse, lengkap dengan negara keluar.
- Batas jendela bersamaan yang dapat diatur, penutupan otomatis saat idle, reset sesi per akun, dan pembersihan cache tanpa menghapus login.

### Keamanan
- Host key SSH diverifikasi dengan pin TOFU: fingerprint ditampilkan untuk konfirmasi pada koneksi pertama, dan perubahan host key berikutnya memblokir koneksi.
- Kata sandi SSH dan passphrase private key tersimpan terenkripsi DPAPI Windows, tidak pernah dalam bentuk plaintext.
- Membuka Muse diblokir bila tunnel akun mati, kecuali Mode langsung dinyalakan secara eksplisit dengan peringatan.
- SOCKS5 hanya mendengarkan di 127.0.0.1; navigasi dan popup dibatasi ke domain Muse/Meta melalui HTTPS.
- Tanpa telemetri, server pengembang, lisensi, OTP otomatis, atau persetujuan otomatis.

### Catatan
- Data portable tersimpan di folder `MuseKu-Desktop-data` di sebelah berkas .exe. Jangan bagikan folder tersebut.
- Berkas .exe belum ditandatangani dengan sertifikat kode; Windows SmartScreen dapat menampilkan peringatan pada pemakaian pertama.
- Verifikasi unduhan dengan berkas `.sha256` yang menyertai rilis ini.
