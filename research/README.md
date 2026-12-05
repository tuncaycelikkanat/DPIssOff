# DPIssOff — Phase 1 Proof of Concept (`research/`)

Bu dizin, `docs/POC_PLAN.md` içinde tanımlanan **Faz 1 Proof of Concept (`POC-01`..`POC-17`)** doğrulama deneylerinin tekrar üretilebilir test kodlarını ve temizlenmiş sonuçlarını içerir.

## Güvenlik ve Kapsam Sınırları
- **Üretim kodu değildir:** `research/` altındaki kodlar yalnızca mimari varsayımları sınamak için yazılmış izole PoC testleridir.
- **Yalnızca yerel ve sentetik trafik:** Tüm deneyler IPv4/IPv6 loopback (`127.0.0.1`, `::1`), Unix soketleri, yerel mock sunucular ve sentetik fixture'lar kullanır.
- **Sistem değişikliği yoktur:** Root/`sudo`, firewall (`nftables`/`iptables`), routing, sistem DNS veya kalıcı `systemd` servisi değişikliği yapılmaz.
- **DPI manipülasyonu yoktur:** Bu PoC seti operasyonel DPI atlatma veya sahte paket enjeksiyonu içermez; yalnızca standart TCP/SOCKS5 yönetimi, sınırlı protokol ayrıştırma, güvenlik sınırları, oturum yaşam döngüsü ve kaynak tüketimini doğrular.
- **Gerçek Discord oturumuna dokunulmaz:** Tüm uygulama testleri sentetik test süreçleriyle yürütülür.

## Çalıştırma

Tüm PoC gruplarını bağımsız biçimde çalıştırmak için:
```bash
python3 research/run_all.py
```

Tek bir deney grubunu çalıştırmak için:
```bash
python3 research/poc/launcher_lifecycle.py
python3 research/poc/proxy_isolation.py
python3 research/poc/security_access.py
python3 research/poc/ipv4_ipv6_dns.py
python3 research/poc/tcp_protocol.py
python3 research/poc/performance_limits.py
```

## Dosya Haritası
- [ENVIRONMENT.md](./ENVIRONMENT.md): Test ortamının donanım/yazılım özellikleri ve sandbox kısıtları.
- [POC_SUMMARY.md](./POC_SUMMARY.md): `POC-01`..`POC-17` merkezi sonuç tablosu, tutarsızlık analizi ve Architecture Freeze değerlendirmesi.
- `poc/`: Tekrar üretilebilir Python 3 PoC modülleri ve ortak test yardımcısı (`common.py`).
- `results/`: Temizlenmiş JSON deney çıktıları (kişisel kullanıcı adı, hostname ve özel yollar arındırılmıştır).
