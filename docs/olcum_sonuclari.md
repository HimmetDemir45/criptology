# Anahtar Dağıtım Ölçümleri

Her yöntem için 10 ölçümün ortalaması (`python -m benchmarks.measure_key_exchange`). Ölçümler tek bilgisayarda, ağ gecikmesi olmadan alınmıştır; yani süreler yalnızca hesaplama maliyetini yansıtır. Rapora girecek nihai değerler, iki bilgisayarlı kurulumda komut yeniden çalıştırılarak güncellenmelidir (süreler makineye göre değişir, boyutlar değişmez).

| Yöntem | Anahtar üretme (ms) | Anahtar değişimi (ms) | Ham veri (byte) | Ağa giden çerçeve (byte) |
|--------|--------------------:|----------------------:|----------------:|-------------------------:|
| RSA-2048 | 33.472 | 1.086 | 550 | 642 |
| DH-2048 | 0.261 | 0.829 | 512 | 602 |
| ECDH (P-256) | 0.036 | 0.255 | 130 | 224 |
| Kyber (ML-KEM-768) | 3.404 | 10.699 | 2272 | 2368 |

- **Anahtar üretme:** sunucunun anahtar çiftini/açık değerini üretmesi.
- **Anahtar değişimi:** istemcinin cevabı hazırlaması + sunucunun AES anahtarını elde etmesi.
- **Ham veri:** `KX_SERVER` + `KX_CLIENT` mesajlarının veri kısmı. **Ağa giden çerçeve:** bunlara uzunluk alanları ve JSON başlığı eklenmiş hali. Wireshark'ta görülen paketler ayrıca TCP/IP başlıklarını içerir.

## Yorum

- **RSA-2048** anahtar üretiminde açık ara en yavaştır (büyük asal arama); değişim kendisi hızlıdır. Her bağlantıda yeni anahtar çifti üretildiği için bağlantı kurma süresine en çok bu yansır.
- **DH-2048** sabit, bilinen parametreler kullandığı için üretim hızlıdır; maliyeti 2048 bitlik modüler üs almadan gelir. Ağda 256 + 256 byte taşır.
- **ECDH (P-256)** hem en hızlı hem en küçüktür: 65 + 65 byte. Aynı güvenlik seviyesinde DH'ye göre çok daha küçük anahtarlar kullanır.
- **Kyber (ML-KEM-768)** süre açısından ECDH'den yavaştır (bu projedeki gerçekleme saf Python olduğu için fark abartılıdır; C/Rust gerçeklemeleri mikrosaniye düzeyindedir), asıl bedeli **boyuttur**: yaklaşık 1184 + 1088 byte, yani ECDH'nin ~17 katı.

## Kuantum dayanıklılığı

RSA, DH ve ECDH'nin güvenliği sırasıyla tam sayı çarpanlarına ayırma ve (eliptik eğri) ayrık logaritma problemlerine dayanır. Yeterince büyük bir kuantum bilgisayarda çalışacak **Shor algoritması** bu problemleri polinom sürede çözer; dolayısıyla üçü de kuantum bilgisayara karşı güvensizdir. Daha kötüsü, saldırgan bugün yakaladığı trafiği saklayıp ileride kuantum bilgisayarla çözebilir ("şimdi topla, sonra çöz"). **Kyber (ML-KEM)** ise kafes tabanlı (Module-LWE) bir yapıya dayanır; bilinen kuantum algoritmaları bu problemi verimli çözemez ve NIST bu yüzden onu FIPS 203 olarak standartlaştırmıştır. Bu projede AES-128 anahtarını taşımak için dört yöntemden yalnızca Kyber kuantum sonrası döneme dayanıklıdır. (Not: Grover algoritması AES-128'in etkin güvenliğini yaklaşık 64 bite düşürür; uzun vadeli koruma için AES-256 önerilir.)
