"""PyQt6 istemci arayüzü — Yunus Özkan.

Çalıştırma (reponun kök klasöründe): python -m client.gui

Arayüz üç parçadır; ağ ve şifreleme mantığı burada değil, client.network.ChatClient'tadır:
- session.py: ChatClient'ı arka plan thread'lerinde çağırır, olaylarını Qt sinyallerine çevirir.
- window.py:  pencere, bağlantı formu, mesaj ve dosya listeleri. Yalnızca sinyalleri dinler.
- __main__.py: uygulamayı başlatır.
"""
