# OASIS — Çok Ajanlı Ağ Savunma Sistemi

![Python](https://img.shields.io/badge/Python-Algılama_ve_analiz-3776AB?logo=python&logoColor=white)
![Docker Compose](https://img.shields.io/badge/Docker_Compose-İzole_laboratuvar-2496ED?logo=docker&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Olay_kayıtları-003B57?logo=sqlite&logoColor=white)
![nftables](https://img.shields.io/badge/nftables-Ağ_müdahalesi-555555)

OASIS, üniversite bitirme projesi kapsamında geliştirilen bir **ağ saldırısı tespit ve müdahale prototipidir**. İzole Docker laboratuvarında ağ trafiğini ve SSH doğrulama hatalarını izler, **13 tür güvenlik olayını** sınıflandırır, engelleme politikasını nftables ile uygular ve olayları Türkçe bir web panelinde açıklanabilir hâle getirir.

**Engelleme kararını kurallar verir; dil modeli (LLM) yalnızca danışmanlık yapar.** Model gecikmesi, kota hatası veya API anahtarının bulunmaması, kural tabanlı müdahaleyi durdurmaz.

## İçindekiler

- [Proje hakkında](#proje-hakkında)
- [Özellikler ve tespit yöntemleri](#özellikler-ve-tespit-yöntemleri)
- [Teknolojiler](#teknolojiler)
- [Sistem mimarisi](#sistem-mimarisi)
- [Çalışma akışı ve modüller](#çalışma-akışı-ve-modüller)
- [Güvenlik](#güvenlik)
- [Klasör yapısı](#klasör-yapısı)
- [Veri yönetimi](#veri-yönetimi)
- [Panel API'si](#panel-apisi)
- [Kurulum ve kullanım](#kurulum-ve-kullanım)
- [Test ve deneysel değerlendirme](#test-ve-deneysel-değerlendirme)
- [Katkılar, sınırlamalar ve gelecek çalışmalar](#katkılar-sınırlamalar-ve-gelecek-çalışmalar)
- [Geliştirici ve lisans](#geliştirici-ve-lisans)

## Proje hakkında

Ağ uyarıları operatöre bir eşik aşıldığını gösterebilir; ancak kararın hangi ölçüme dayandığı, önceki olayların süreyi neden değiştirdiği ve otomatik müdahalenin gerçekten uygulanıp uygulanmadığı aynı arayüzde her zaman görülemez. Müdahale kararını doğrudan bir dil modeline bırakmak ise gecikme, hizmet erişilebilirliği ve doğrulanamayan çıktı gibi ek sorunlar doğurur.

OASIS bu iki işi ayırır: **ölçüm, sınıflandırma ve müdahale** yerel ve deterministik bileşenlerde; **ikinci görüş ve açıklama** ayrı bir danışmanlık akışında yürütülür. Böylece öğrenci veya araştırmacı, aynı olay üzerinde paket özetini, kararın gerekçesini, uygulanan işlemi ve ajanların değerlendirmesini karşılaştırabilir. Proje, ağ güvenliği eğitimi ve laboratuvar deneyleri için tasarlanmıştır; genel amaçlı bir üretim IPS'si değildir.

## Özellikler ve tespit yöntemleri

Algılayıcı, geçitten geçen trafiği **beş saniyelik pencerelerde** kaynak ve gerektiğinde hedef bazında özetler. Paketleri topluca depolamak yerine karar için gerekli sayaçlar, benzersiz port sayıları ve hedef çeşitliliği gibi ölçümler üretir.

| Olay ailesi | Türler | Tespit yaklaşımı |
| --- | --- | --- |
| Port taraması | TCP port, gizli, ACK ve UDP taramaları | Protokol ve TCP bayrağına göre ayrı benzersiz hedef port kümeleri tutulur. |
| Zaman ve kaynak boyutunda tarama | Yavaş, yatay ve dağıtık taramalar | Yavaş taramada bir kaynağın port kümeleri 60 saniyelik kayan pencerede birleştirilir. Yatay taramada hedef adres çeşitliliği, dağıtık taramada ise ortak bir hedefe yönelik farklı kaynakların katkıları değerlendirilir. |
| Trafik taşması | SYN, ICMP ve UDP taşmaları | Kaynak başına paket hızı hesaplanır ve ilgili protokol eşiğiyle karşılaştırılır. |
| Ek sinyaller | Tuzak port erişimi, ARP sahteciliği ve tekrarlanan SSH doğrulama hataları | Tuzak portlarda bağlantı girişimi gözlenir. ARP iddiaları, geçidin ve yakın zamanda öğrenilmiş adres–MAC eşleşmelerinin bilgisiyle karşılaştırılır. SSH, ayrı günlük akışından kaynak bazında değerlendirilir. |

**Kural önceliği:** Kaynak bazlı sınıflandırıcı ilk eşleşen kuralı döndürür. Bir pencere birden fazla koşulu sağladığında her biri için ayrı kaynak alarmı üretilmez. Dağıtık tarama ve ARP için ayrı kayıt akışları, SSH için ayrı günlük okuma yolu vardır.

| Olay türü | Eşik (5 sn'lik pencere, aksi belirtilmedikçe) | Risk |
| --- | --- | --- |
| `port_scan` | ≥ 20 farklı SYN portu | Orta |
| `stealth_scan` | ≥ 20 port, NULL/FIN/XMAS bayrakları | Orta |
| `ack_scan` | ≥ 20 port, yalnızca ACK | Orta |
| `udp_scan` | ≥ 20 farklı UDP portu | Orta |
| `slow_scan` | 60 sn'lik kayan pencerede ≥ 20 port | Orta |
| `horizontal_scan` | ≥ 20 farklı hedef adres | Orta |
| `distributed_scan` | Tek hedefe ≥ 2 kaynak, toplam ≥ 20 port | Orta |
| `tripwire` | Tuzak porta 1 bağlantı girişimi | Orta |
| `syn_flood` | ≥ 50 SYN/sn | Yüksek |
| `icmp_flood` | ≥ 50 ICMP/sn | Yüksek |
| `udp_flood` | ≥ 50 UDP/sn | Yüksek |
| `arp_spoof` | 1 sahte ARP iddiası | Yüksek |
| `ssh_bruteforce` | 60 sn'de 5 başarısız parola (saldırgan alt ağından) | Yüksek |

Yavaş ve yatay tarama kuralları laboratuvar yapılandırmasında açıktır. Eşikler laboratuvar ölçümlerine göredir.

**Kademeli müdahale:** Politika basamakları 5 dakika, 30 dakika ve elle kaldırılana kadar engellemedir. Orta risk ilk, yüksek risk ikinci basamaktan başlar. Aynı kaynak ve çalışma kipindeki son bir saatlik engel kararları basamağı üst sınıra kadar artırır. İzinli veya zaten engelli kaynaklar yeniden engellenmez. ARP vakalarında IP engeline ek olarak MAC temelli filtreleme ve geçidin ARP bilgisini düzeltmeye yönelik işlemler uygulanabilir.

**Erken inceleme:** Eşiğin altında kalan tekrarlı etkinlik, yerel analist tarafından ayrı bir inceleme önerisine dönüştürülebilir. Bu öneri doğrulanıp panelde gösterilir; alarm veya engel kararı üretmez. Yatay tarama önceliklendirmesi de paneldeki inceleme sırasına ilişkindir, güvenlik duvarı politikasını değiştirmez.

## Teknolojiler

| Teknoloji | Kullanım amacı | Projedeki görevi |
| --- | --- | --- |
| Python 3 | Algılama, servis mantığı ve doğrulama | Algılayıcı, dedektör, müdahale servisi, ajanlar, panel sunucusu ve deney betikleri |
| Scapy | Paket yakalama ve çözümleme | Ağ başlıklarını, protokol bayraklarını ve ARP kayıtlarını işler |
| Docker Compose, Debian | Tekrarlanabilir çalışma ortamı | Hizmetleri, izole ağları ve paylaşılan birimleri tanımlar |
| nftables, iproute2 | Linux ağ yönetimi | Geçit yalıtımı, IP/MAC filtreleri ve ağ yapılandırması |
| OpenSSH | Kimlik doğrulama olay kaynağı | Laboratuvar kurbanının başarısız parola girişimlerini ayrı günlükte üretir |
| SQLite, JSON, JSONL | Kalıcılık ve süreçler arası iletişim | Olayları, ajan çıktılarını, pencere özetlerini ve işlem isteklerini saklar |
| HTML, CSS, JavaScript, SSE | Web tabanlı gözlem | Canlı trafik akışı, olay geçmişi, ajan izleri ve engel kaldırma isteği |
| Python `http.server` | Yerel HTTP sunucusu | Statik panel ve API; ayrı bir web çatısı gerektirmez |
| Google Gen AI ve Anthropic SDK'ları | İsteğe bağlı LLM erişimi | Gemini veya Anthropic üzerinden değerlendirme ve açıklama |
| Bash, Git, `unittest` | Laboratuvar işletimi, sürümleme ve test | Yardımcı betikler, geliştirme geçmişi, otomatik doğrulama |

## Sistem mimarisi

[![OASIS'in özgün mimari akış şeması](docs/oasis_infographic.png)](docs/oasis_infographic.png)

**Demo videosu:** [MITM saldırısı ve tespiti (MP4, 7,7 MB)](docs/oasis_mitm_demo.mp4). GitHub'da bağlantıya tıklayınca tarayıcıda oynatılır.

Özgün görsel laboratuvar topolojisini, 13 tespit türünü ve çok ajanlı analiz hattını gösterir. Her aşamanın ayrıntısı için [uçtan uca akış şemasına](docs/oasis_flowchart.png) bakın. Aşağıdaki şema, `multi-agent` dalındaki servis ve veri bağlantılarını özetler.

```mermaid
flowchart LR
    GW["Docker ağ geçidi"] -->|Paket gözlemi| S["Algılayıcı"]
    V["Laboratuvar kurbanı / OpenSSH"] -->|Salt okunur günlük| D["Dedektör"]
    S -->|Kaynak, hedef ve ARP özetleri| D
    D -->|JSONL alarmı| R["Müdahale servisi"]
    R -->|nftables| GW
    R -->|İşlem sonucu| DB[("SQLite")]
    DB -->|Engel kayıtları| C["Çok ajanlı koordinatör"]
    C -->|Süzülmüş sayısal kanıt| L["İsteğe bağlı LLM sağlayıcısı"]
    L -->|Danışman görüşü| C
    C -->|Görüşler ve açıklamalar| DB
    D -->|İnceleme önerisi| C
    DB -->|Salt okunur sorgu| UI["Web paneli"]
    S -->|Canlı sayaçlar| UI
    C -->|İsteğe bağlı öneri değerlendirmesi| UI
    UI -->|Engel kaldırma kuyruğu| R
```

Mimari, **dosya tabanlı bir olay işleme hattı** ve ayrı yetkilere sahip servislerden oluşur. Dedektör ağ erişimine ihtiyaç duymaz. Müdahale servisi geçidin ağ ad alanında çalışır; panelin ve ajanların güvenlik duvarı yetkisi yoktur. Eşikler ve müdahale basamakları model istemlerinden bağımsız, kodla tanımlanır. Ajan seçiminde olay türüne dayalı yönlendirme; model çıktısında ise doğrulama ve yerel şablona dönme yaklaşımı kullanılır. Bu ayrım, bileşenlerin yapay girdilerle ve sağlayıcıya bağlanmadan sınanmasını kolaylaştırır.

## Çalışma akışı ve modüller

1. **Girdinin toplanması:** Algılayıcı paketleri pencere bazında özetler. SSH okuyucusu kurbanın günlüğündeki uygun başarısız giriş satırlarından ayrı olay üretir.
2. **Alarm üretimi:** Dedektör kuralları değerlendirir, geçerli eşleşmeleri alarm dosyasına ekler. Yerel analist yalnızca inceleme önerisi oluşturabilir.
3. **Karar ve uygulama:** Müdahale servisi adresi ve izin listesini denetler, engel süresini hesaplar ve uygulama sonucunu olay tablosuna kaydeder.
4. **Ajan değerlendirmesi:** Koordinatör engel kaydını ve yakın geçmişin özetini alır. Olay türüne yönlendirilen uzman ile bağımsız analistin görüşleri, yerel eleştirmen tarafından kural kanıtıyla karşılaştırılır. Açıklayıcı sonuçları Türkçe metne dönüştürür. Sürmekte olan ve tamamlanan adımlar ayrı bir işbirliği kaydından izlenir.
5. **Operatör görünümü:** Panel, olay durumunu SQLite'dan; canlı trafiği algılayıcının güncel özetinden okur. Kullanıcı, tespit gerekçesini ve danışman görüşlerini inceler; gerekiyorsa engel kaldırma isteği gönderir.

| Modül | Sorumluluk ve önemli giriş noktaları |
| --- | --- |
| [Algılayıcı](src/sensor.py) | `handle` sayaçları günceller; `flusher` pencere kayıtlarını üretir; `write_live` canlı özeti atomik dosya değişimiyle günceller. |
| [Dedektör](src/detector.py) | `check`, `check_target` ve `check_arp` sırasıyla kaynak, ortak hedef ve ARP bulgularını değerlendirir. |
| [SSH okuyucusu](src/ssh_guard.py) ve [yerel analist](src/analyst.py) | SSH için IP başına kayan zaman dizisi tutar. Yerel analist, eşik altı örüntüyü inceler; `gate` izin verilen öneri biçimini doğrular. |
| [Müdahale](src/responder.py), [politika](src/policy.py), [engel kaldırma](src/unblock.py) | `process` alarmı işleyip sonucu kaydeder; `UnblockRequests` kuyruğu tüketir. Risk, tekrar penceresi ve süre basamakları ayrı politika modülündedir. |
| [Koordinatör](src/coordinator.py) | `run_once` bekleyen kayıtları alır; `process` görüşleri ve açıklamayı birleştirir; `critic` uzlaşma, çelişki veya inceleme sonucunu belirler. |
| [Uzman](src/specialist.py), [açıklayıcı](src/explainer.py), [yeniden deneme](src/retry.py) | Kanıt yükünü süzer, yanıt biçimini ve sayısal iddiaları denetler; model kullanılamadığında yerel görüş veya şablon üretir. |
| [Panel sunucusu](src/dashboard.py) ve [arayüz](src/dashboard_static/) | `Handler` durum, canlı akış ve işlem isteklerini hizmete açar. Tarayıcı olayları ve ajan adımlarını gösterir. |

`main` dalındaki bağımsız uzman ve açıklayıcı servislerinden farklı olarak, `multi-agent` dalı bunları koordinatör altında toplar. Bu dalda bağımsız eski servisler yalnızca `legacy` profiline aittir. Koordinatörle aynı anda başlatılmaları gerekmez.

## Güvenlik

- **Ağ ayrımı:** Laboratuvar alt ağlarında Docker IP maskelemesi kapalıdır. Geçitte varsayılan rota kaldırılır ve ayrı bir nftables tablosu laboratuvar alt ağları dışına yönlendirilen trafiği sınırlar. Model erişimi, laboratuvar ağına katılmayan yönetim servisinden yapılır.
- **En az yetki:** Algılayıcı ham paket yakalama, müdahale servisi ağ kuralı uygulama yetkisine sahiptir. Panel ayrı ağda, yükseltilmiş yetki olmadan, salt okunur kök dosya sistemi ve salt okunur olay birimiyle çalışır.
- **Panel sınırları:** Ana makineye yalnızca geri döngü adresinden açılır. İzinli `Host`, işlem için aynı kaynak (`Origin`), özel başlık, gövde boyutu ve hız kontrolleri uygulanır. Güvenlik başlıkları kullanılır; arayüz olay metinlerini HTML olarak yorumlamaz. Kullanıcı hesabı, rol tabanlı yetkilendirme veya yerleşik HTTPS yoktur.
- **İsteklerin yeniden doğrulanması:** Panel engeli doğrudan kaldırmaz. Müdahale servisi kuyruktaki IP'yi ve güvenlik duvarındaki mevcut engeli yeniden denetler. Yeniden başlatma öncesinden kalan istekler yürütülmez.
- **Model veri sınırı:** Dış sağlayıcıya sayısal özetler ve izinli kategoriler gönderilir; IP/MAC adresleri, kullanıcı adları, ham günlükler ve paket içerikleri gönderilmez. Yanıt şeması ve sayısal dayanak denetimi hatalı çıktıları azaltır; metnin tüm anlamını doğruladığı varsayılmaz.

## Klasör yapısı

```text
oasis-network-defense/
├── README.md
├── docker-compose.yml          # Servisler, ağlar ve kalıcı birimler
├── .env.example               # İsteğe bağlı model sağlayıcısı ayarları
├── requirements.txt           # Model sağlayıcısı istemcileri
├── docker/
│   ├── gateway/               # Geçit ve nftables yapılandırması
│   ├── attacker/              # İzole laboratuvarın trafik kaynağı imajı
│   ├── victim/                # HTTP ve SSH gözlem hedefi
│   ├── common/                # Ortak ağ kurulum betiği
│   ├── core/                  # Algılayıcı, dedektör ve müdahale imajı
│   ├── agents/                # Ajan imajı
│   └── dashboard/             # Panel imajı
├── src/
│   ├── sensor.py, detector.py, ssh_guard.py, analyst.py
│   ├── responder.py, policy.py, unblock.py
│   ├── coordinator.py, specialist.py, explainer.py, retry.py
│   └── dashboard.py, dashboard_static/
├── scripts/                   # Laboratuvar yardımcıları ve çevrimdışı değerlendirme
├── tests/                     # Birim ve bileşen testleri
└── docs/
    ├── oasis_infographic.png   # Özgün mimari görseli
    ├── oasis_flowchart.png     # Uçtan uca ayrıntılı akış şeması
    ├── oasis_mitm_demo.mp4     # MITM demo videosu
    ├── lab-notes.md            # Ayrıntılı laboratuvar ve geçmiş test notları
    ├── evaluation.md          # Değerlendirme protokolü
    └── pilot/, extended/, study/  # Deney kayıtları ve sonuçlar
```

Depoda doğrulanabilen proje görseli yukarıdaki akış şemasıdır; panel ekran görüntüsü için bağlantı eklenmemiştir.

## Veri yönetimi

Docker birimleri ilk çalıştırmada oluşturulur. Ayrı bir veri tabanı sunucusu veya kullanıcı tarafından yürütülen bir şema kurulumu gerekmez. Ortak veri biriminde `data/oasis.db`, kaynak/hedef/ARP pencere dosyaları, `alerts.jsonl` ve güncel JSON özetleri tutulur. SSH günlüğü ve engel kaldırma istekleri ayrı birimlere ayrılır.

| SQLite tablosu | Anahtar | Saklanan veri |
| --- | --- | --- |
| `events` | `id` | Zaman, kaynak, olay türü, risk, işlem, süre, kip, gerekçe ve JSON kanıt |
| `analyses` | `event_id` | Uzman, model, görüş, güven, risk değerlendirmesi ve gerekçeler |
| `explanations` | `event_id` | Model veya şablon etiketi, zaman ve açıklama metni |
| `collaboration` | `event_id` | Aşama, durum, JSON mesaj izi ve güncellenme zamanı |

Ajan tabloları `event_id` üzerinden `events.id` ile **mantıksal olarak** ilişkilendirilir; DDL bu bağlantıları yabancı anahtar kısıtı olarak tanımlamaz. Panel aktif engel görünümünü olay geçmişinden türetir; bunun güvenlik duvarındaki gerçek durumla son denetimi, işlem sırasında müdahale servisine aittir.

## Panel API'si

| Metot | Uç nokta | İşlev |
| --- | --- | --- |
| GET | `/` | Türkçe web paneli |
| GET | `/api/state` | Özet, olaylar, aktif engeller, ana makine durumu ve varsa güncel inceleme önerisi. Veri tabanı hazır değilse HTTP 200 içinde `ok: false` dönebilir. |
| GET | `/api/live` | Sunucu tarafından gönderilen olaylar (SSE); `text/event-stream` içinde canlı sayaçlar. Akış sınırı dolduğunda HTTP 503 döner. |
| POST | `/api/unblock` | Etkinse ve kaynak aktif engel görünümündeyse, isteği kuyruğa ekler. HTTP 202 işlemin uygulanmasını değil kabul edildiğini bildirir. |

Durum uç noktasını okumak için:

```sh
curl http://127.0.0.1:8080/api/state
```

Engel kaldırma istek biçimi (IP örnektir; gerçek istekte paneldeki aktif engel kullanılır):

```http
POST /api/unblock HTTP/1.1
Host: 127.0.0.1:8080
Origin: http://127.0.0.1:8080
X-OASIS-Action: unblock
Content-Type: application/json
Content-Length: 18

{"ip":"192.0.2.1"}
```

Kabul edilen bir isteğin yanıt biçimi: `{"ok":true,"ip":"192.0.2.1"}`. IP aktif engelde değilse HTTP 409, istek sınırı aşılırsa HTTP 429 dönebilir. Özel başlık bir kimlik doğrulama anahtarı değildir.

## Kurulum ve kullanım

> [!WARNING]
> OASIS güvenlik duvarı değişiklikleri yapar ve laboratuvar imajları test trafiği araçları içerir. Yalnızca kontrol ettiğiniz izole Docker laboratuvarında kullanın.

**Gereksinimler:** Git, çalışan Docker motoru ve Docker Compose v2.24 veya üzeri. İlk imaj derlemesi temel imajları ve paketleri indirebilir. Ana makineye ayrıca Python, SQLite sunucusu veya nftables kurulmaz. API anahtarı zorunlu değildir.

```sh
git clone --branch multi-agent https://github.com/mustafaonler/oasis-network-defense.git
cd oasis-network-defense
docker compose up -d --build
docker compose ps
```

**Hızlı deneme (Git Bash veya Linux kabuğu):**

```sh
bash scripts/demo.sh       # yaklaşık 2 dk sunum demosu; başında olay kaydını temizler
bash scripts/scenario.sh   # 13 aşamalı doğrulama; sonda PASS/FAIL raporu verir
```

**İsteğe bağlı model yapılandırması:** [.env.example](.env.example) dosyasını `.env` olarak kopyalayıp `GEMINI_API_KEY` veya `ANTHROPIC_API_KEY` değişkenlerinden birini ayarlayın. İkisi de ayarlıysa Gemini önceliklidir. `OASIS_MODEL` yalnızca geçerli bir modelle varsayılanı değiştirmek için kullanılır; boş değer vermek yerine yorum satırında bırakın. Anahtar dosyasını paylaşmayın. Model çağrıları ücretli olabilir. Çalışan ortamda değişikliği uygulamak için:

```sh
docker compose up -d --force-recreate coordinator
```

**Panelde bir olayın yaşam döngüsünü izleme:**

1. [Yerel paneli](http://127.0.0.1:8080) açın. Trafik görünümünü, olay listesini ve aktif engelleri ayrı ayrı inceleyin.
2. Bir olay oluştuğunda türünü, kural kanıtını, riskini ve işlem sonucunu karşılaştırın. Ajan kaydı oluştuğunda ayrıntıda uzman görüşünü ve açıklamayı okuyun.
3. Bir engelin kaldırılmasını panelden isteyin. Kuyruğa kabul ile uygulanmış işlem arasındaki farkı, olay geçmişi ve aktif engel görünümünden kontrol edin.
4. Servis günlüklerini görmek veya laboratuvarı kalıcı birimleri silmeden durdurmak için:

```sh
docker compose logs --tail 50 sensor detector responder coordinator dashboard
docker compose down
```

## Test ve deneysel değerlendirme

[Test paketi](tests/) Python `unittest` tabanlıdır. Paket özetleme, ARP, kurallar ve pencere davranışı, SSH günlükleri, model yanıt biçimi ve gizliliği, yeniden deneme, koordinasyon, panel ve engel kaldırma kuyruğu gibi bileşenleri kapsar. Sağlayıcı çağrılarının taklit edildiği testler için API anahtarı gerekmez. Tam paketi yerelde çalıştırmak için Scapy ve Linux dosya izinleriyle uyumlu bir Python ortamı gerekir; çekirdek imajı bu amaçla kullanılabilir:

```sh
docker compose build sensor
docker run --rm --network none -v "${PWD}/tests:/app/tests:ro" -v "${PWD}/scripts:/app/scripts:ro" -v "${PWD}/docs:/app/docs:ro" oasis/core:dev python3 -m unittest discover -s tests
```

Geçici sağlayıcı hataları için sınırlı yeniden deneme vardır; kota ve diğer istemci hataları aynı şekilde yeniden denenmez. Şemaya uymayan görüş veya kanıtsız sayısal ifade doğrulanmış çıktı olarak saklanmaz. Geçerli model sonucu alınamadığında yerel görüş ve açıklama kullanılır. Güvenlik duvarı uygulaması başarısız olursa işlem `block_failed` olarak kayda geçer.

| Çalışma | Arşivlenmiş sonuç | Yorum sınırı |
| --- | --- | --- |
| CTU-13, 11. senaryo | 419 eşleşen kaynak penceresinde 43 doğru alarm, 30 kaçırılan pozitif pencere, 346 doğru negatif ve 0 yanlış alarm | Pozitif etiket botnet kaynağını temsil eder; tek tek saldırı türlerini veya canlı müdahaleyi doğrulamaz. |
| CIC-IDS2017 Cuma, port taraması (ham paketler) | Yön ve zamanı kesin eşleşen paketlerle 49 tarama grubunun 40'ı yakalandı (8 kaçırıldı, 1 eşleşmedi); 19.972 normal pencerede 0 yanlış alarm. Kaçırılan 79 pencerede yalnızca 1–9 port var | Yalnızca tek kaynaklı `port_scan` kuralı ölçüldü; pencereler saate hizalıdır ve birbirine bağlıdır. Eşik ve politika değiştirilmedi. |
| Canlı Docker doğrulaması (24 Aralık 2026) | `scenario.sh` ile 13 aşamada 18/18 kontrol geçti. 13 türün tamamı canlıda engellendi ve ajan hattından geçti. Birim testleri 193/193 | Tek laboratuvar çalıştırmasıdır. Saldırılar tek ağda üretilmiştir; gerçek ağ doğruluğunu ölçmez. |
| Tek ve çok ajanlı açıklama | 15 benzersiz vakada tek ajan 8, çok ajan 9 geçer değerlendirme | Mimari etiketleri gizlenmiş arşiv değerlendirmesidir; tek bir yapay zekâ değerlendiricisi ve küçük örneklem üstünlük kanıtlamaz. |
| API çağrıları | 22 kayıtlı çiftte medyan süre tek ajan için 1,48 sn, çok ajan için 6,04 sn | Geçmiş koşulara aittir. Eksik kullanım metadatası nedeniyle maliyet tahminleri fatura, kayıtlı hata oranları da kesin hata oranı değildir. |

[Yöntem ve ölçüm kapsamı](docs/evaluation.md) · [Sonuçlar, sınıf bazında metrikler ve API maliyetleri](docs/study/results.md) · [Laboratuvar notları ve geçmiş testler](docs/lab-notes.md)

## Katkılar, sınırlamalar ve gelecek çalışmalar

**Katkı:** Proje, ağ trafiğini ölçme, Linux'ta sınırlı yetkiyle müdahale etme ve kararları açıklama adımlarını aynı izole ortamda birleştirir. Akademik açıdan tespit kalitesi ve açıklama kalitesini ayrı ölçer; model tabanlı değerlendirmenin gecikme ve maliyetini de görünür kılar. Paket işleme, ağ yalıtımı, olay veri modelleme, güvenli API tasarımı ve deneysel doğrulama bu çalışmada birleşen başlıca mühendislik alanlarıdır.

**Sınırlamalar:** Eşikler ve topoloji laboratuvara göre ayarlanmıştır. Sabit pencereler ve kural sırası bazı olayları kaçırabilir veya baskın türün arkasında bırakabilir. SQLite ve dosya kuyrukları paylaşımlı, yüksek hacimli üretim altyapısı için tasarlanmamıştır. Model görüşü saldırganın niyetini kanıtlamaz. Ölçülen veri ve koşullar dışındaki doğruluk, ölçeklenebilirlik ve kullanılabilirlik garanti edilmez.

**Gelecek çalışmalar:** Yön ve zaman bilgisi korunmuş bağımsız etiketli paketlerle tür bazında test kapsamını genişletmek; eşik ayarlarını ayrı doğrulama verisiyle değerlendirmek; tek ve çok ajanlı çıktıları daha büyük bir örneklem ve bağımsız değerlendiricilerle karşılaştırmak; uzun çalışmalarda kuyruk büyümesini, kaynak kullanımını ve geri kazanımı ölçmek. Panelin yerel laboratuvar dışında kullanımı düşünülürse kimlik doğrulama, yetkilendirme ve TLS ayrı bir tasarım çalışması gerektirir.

## Geliştirici ve lisans

**Geliştirici:** Mustafa Önler — üniversite bitirme projesi. Üniversite ve danışman bilgileri depo kayıtlarında belirtilmemiştir.

Depoda ayrı bir lisans dosyası bulunmamaktadır.
