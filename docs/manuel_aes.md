# 5. Manuel AES (rapor bölümü taslağı)

Yunus Özkan, 445873

## 5.1. Ne yapıldı?

AES-128 blok şifresi hiçbir kriptografi kütüphanesi kullanılmadan Python ile yazıldı. Kod iki dosyadadır:

- `crypto/aes_manual/core.py`: 16 byte'lık tek bir bloğun şifrelenmesi ve çözülmesi
- `crypto/aes_manual/__init__.py`: CBC çalışma modu ve PKCS#7 dolgusu

AES'te 16 byte'lık blok, sütun sütun doldurulan 4x4'lük bir durum matrisi olarak işlenir. 128 bitlik anahtardan 11 tur anahtarı üretilir. Şifreleme önce ilk tur anahtarının eklenmesiyle başlar, ardından 10 tur uygulanır.

| Dönüşüm | Ne yapar? | Kodda |
|---|---|---|
| SubBytes | Her byte'ı S-box'taki karşılığıyla değiştirir. Doğrusal olmayan tek adımdır. | `sub_bytes` |
| ShiftRows | r. satırı r byte sola döndürür, byte'ları sütunlar arasında karıştırır. | `shift_rows` |
| MixColumns | Her sütunu GF(2⁸) üzerinde sabit bir matrisle çarpar. Son turda uygulanmaz. | `mix_columns` |
| AddRoundKey | Durumu o turun anahtarıyla XOR'lar. | `add_round_key` |

Çözme, bu dönüşümlerin terslerini ters sırada uygular. S-box tablosu elle yazılmadı; tanımından (GF(2⁸)'de ters alma ve affine dönüşüm) program açılırken hesaplanır.

## 5.2. Doğrulama

- FIPS-197 Ek B ve Ek C.1 blok vektörleri, Ek A.1 anahtar genişletme vektörü
- NIST SP 800-38A F.2.1 CBC-AES128 vektörü
- Aynı anahtar ve IV ile kütüphaneli AES (`cryptography` paketi) çıktısıyla karşılaştırma

Testler `tests/test_aes_manual.py` ve `tests/test_compare_aes.py` dosyalarındadır.

## 5.3. Kütüphaneli AES ile karşılaştırma

Aynı anahtar, aynı IV ve aynı düz metin verildiğinde iki gerçeklemenin çıktısı **byte byte aynıdır**. Komut:

```bash
python -m benchmarks.compare_aes --runs 10
```

10 ölçümün ortalaması (Linux sanal makine, Python 3.13; süreler bilgisayara göre değişir):

| Düz metin (byte) | Çıktı (byte) | Çıktılar aynı mı? | Manuel şifreleme (ms) | Kütüphane şifreleme (ms) | Manuel çözme (ms) | Kütüphane çözme (ms) |
|---:|---:|:---:|---:|---:|---:|---:|
| 16 | 48 | evet | 0.113 | 0.005 | 0.654 | 0.008 |
| 1024 | 1056 | evet | 3.728 | 0.010 | 21.557 | 0.005 |
| 4096 | 4128 | evet | 14.366 | 0.010 | 81.427 | 0.006 |
| 65536 | 65568 | evet | 228.067 | 0.055 | 1246.887 | 0.018 |

**Süre farkı.** Manuel sürüm her byte'ı Python döngüsünde işler. Kütüphane ise derlenmiş OpenSSL kodunu kullanır; OpenSSL, destekleyen işlemcilerde AES komutlarından (AES-NI) da yararlanır. Manuel çözme, şifrelemeden yaklaşık 5-6 kat yavaştır: ters MixColumns'un katsayıları (0E, 0B, 0D, 09) genel GF(2⁸) çarpımı ister, şifrelemedeki 02 ve 03 ise tek bir `xtime` ile hesaplanır.

## 5.4. Çıktı hangi durumlarda farklı olur?

İki gerçekleme aynı algoritmayı uygular. Farklı çıktı görülürse nedeni AES'in kendisi değil, aşağıdaki seçimlerden biridir.

**IV.** Her şifrelemede rastgele 16 byte'lık yeni bir IV üretilir. Bu yüzden aynı metin iki kez şifrelendiğinde, aynı gerçekleme kullanılsa bile çıktı değişir. Karşılaştırma yapılırken iki tarafa aynı IV verilmelidir. IV gizli değildir; çözme için gerektiğinden şifreli metnin başına eklenir.

**Padding.** AES yalnızca 16 byte'lık bloklarla çalışır. PKCS#7, eksik olan N byte'ı N değerli N byte ile doldurur. Metin zaten 16'nın katıysa tam bir blok (16 tane `10`) eklenir; böylece dolgunun nerede başladığı her zaman bellidir. Toplam çıktı bu yüzden `16 (IV) + (uzunluk // 16 + 1) * 16` byte'tır. Farklı bir dolgu seçilseydi son blok farklı çıkardı.

**Çalışma modu.** ECB modunda her blok bağımsız şifrelenir ve aynı düz metin blokları aynı şifreli blokları verir:

```
ECB: a36b4090467e9c1c32bacef977f59622 a36b4090467e9c1c32bacef977f59622
CBC: fcb6d17b6a0b955514ce83c7912839f7 ca89a811a119620f74ea8bc2a3af8af8
```

CBC'de her blok şifrelenmeden önce bir önceki şifreli blokla XOR'landığı için tekrarlar gizlenir. Projede bu nedenle CBC kullanıldı.

## 5.5. Sınırlılıklar

- CBC gizlilik sağlar ama verinin değiştirildiğini fark ettirmez. Gerçek bir üründe AES-GCM gibi kimlik doğrulamalı bir mod tercih edilir.
- S-box tablo aramaları zamanlama saldırılarına karşı korumalı değildir. Manuel sürüm öğrenme amaçlıdır.
