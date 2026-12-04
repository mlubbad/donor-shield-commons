# Saha Güvenlik Rehberi: Küçük İnsani Yardım Kuruluşları İçin 15 Dakikalık Kontrol Listesi

**Hedef kitle:** 5-50 kişilik sivil toplum kuruluşları, bağış portalları ve yerel gönüllü BT sorumluları.

## 1. Bağış Portalını ve Ödeme Akışını Koruma (`DSC-TLS`, `DSC-PAY`, `DSC-PCI`)
- Web kök dizininde kalan `.env`, `.git/HEAD`, `wp-config.php.bak` ve `.sql` yedeklerini hemen kaldırın ve Nginx/Cloudflare üzerinde erişimi kapatın.
- Bağış ve ödeme sayfalarından reklam piksellerini (Meta Pixel vb.) çıkarın; yalnızca yetkilendirilmiş ödeme iframe bileşenlerini (Stripe Elements, iyzico Hosted Checkout) kullanın.
- Ödeme webhook uç noktalarında ham gövde üzerinde kriptografik imza doğrulaması yapmadan bağış kaydını onaylamayın.

## 2. Acil Yardım Kampanyaları Öncesi E-Posta Sahteciliğini Önleme (`DSC-DNS`)
- Alan adınız için geçerli bir `SPF` kaydı (`-all`) ve aşamalı olarak `p=quarantine` veya `p=reject` düzeyinde `DMARC` politikası yayınlayın.

## 3. Yapay Zeka ve Ortak Gelen Kutusu Denetimi (`DSC-AI`)
- Gelen bağışçı e-postalarını doğrudan sistem komutlarına eklemeyin (prompt enjeksiyonu riski).
- Yapay zeka iş akışlarına insan onayı olmadan iade veya toplu e-posta gönderme yetkisi vermeyin.
- Harici yapay zeka servislerine gönderilen metinlerden IBAN, T.C. Kimlik Numarası ve kart bilgilerini mutlaka maskeleyin.
- Sessiz değişiklikleri yakalamak için haftalık `donor-shield lock --verify` komutunu çalıştırın.
