# ScamTracker untuk Termux

Alat ini mencatat bukti penipuan dan memeriksa informasi publik. Alat ini tidak mengambil password, tidak membobol akun, dan tidak melacak lokasi secara tersembunyi.

## Persiapan

Buka aplikasi Termux, lalu jalankan:

```bash
pkg update
pkg install python
pkg install tesseract
termux-setup-storage
cd ~/storage/shared
```

Letakkan folder `ScamTracker` di penyimpanan bersama, lalu masuk ke foldernya:

```bash
cd ScamTracker
```

## Menjalankan

```bash
python scam_tracker.py
```

Pilih menu dengan mengetik angka, lalu tekan Enter.

## Pilihan Menu

1. Tambah laporan penipuan  
   Masukkan nama, nomor, akun, domain, URL, kerugian, lokasi yang diketahui secara sah, serta deskripsi kejadian.
   Jika tidak tahu nomor rekening, akun, domain, URL, atau lokasi, cukup tekan Enter. Data yang tidak tersedia boleh dikosongkan.

2. Lihat daftar laporan  
   Menampilkan semua laporan yang tersimpan di Termux.

3. Cari laporan  
   Cari laporan berdasarkan nama, nomor, akun, domain, atau deskripsi.

4. Periksa nomor/akun/domain/email  
   Pilih jenis data yang ingin diperiksa, kemudian masukkan nilainya. Gunakan hasil untuk pencatatan dan pelaporan, bukan untuk menyimpulkan identitas.

5. Baca header email `.eml`  
   Masukkan path file email mentah yang sudah disimpan. Header dapat membantu melihat jalur pengiriman dan hasil autentikasi.

6. Ekspor laporan ke JSON  
   Masukkan nama file, misalnya `laporan.json`.

7. Ekstrak informasi dari foto atau bukti  
   Masukkan path gambar atau file teks. Tesseract akan membaca nomor telepon, email, URL, domain, dan kemungkinan nomor rekening. Pasang OCR dengan `pkg install tesseract`.

8. Keluar dari aplikasi

## Bukti yang Perlu Disimpan

- Screenshot percakapan
- Nomor dan nama akun WhatsApp
- Tautan atau domain penipuan
- Bukti transfer
- Header email mentah berformat `.eml`
- Tanggal dan waktu kejadian

Laporkan bukti melalui fitur laporan WhatsApp, penyedia email, platform terkait, atau kepolisian. Jangan mengirimkan password kepada siapa pun.
