**[English](README.md)** | **Русский** | **[Клиенты](#десктопные-и-мобильные-клиенты)** | **[Документация (`docs/ru/`)](#карта-документации)** ([папка](docs/ru/)) | **[Портал документации](https://nikgrebnev.github.io/dabula/?lang=ru)** | **[Интерактивный конструктор](https://nikgrebnev.github.io/dabula/constructor/?lang=ru)** | **[Для LLM (`llms.txt`)](llms.txt)**

# Dabula

**Dabula** — проверенный в продакшене, отказоустойчивый форк [Slack Nebula](https://github.com/slackhq/nebula) (`github.com/nikgrebnev/dabula`, ветка `main` == `dabula/v1.12` с отслеживанием upstream `slackhq/nebula`). Он сохраняет zero-trust PKI-идентичность, шифрование Noise `IX` и файрвол на основе идентичности внутри единого статического бинарника `nebula` без зависимостей на C — добавляя всё необходимое для работы в условиях блокировок DPI/TSPU, multi-WAN каналов, exit-узлов в контейнерах без root, десктопного killswitch, мобильных парков устройств и постквантовой миграции.

---

## Десктопные и мобильные клиенты

Все клиентские приложения Dabula **полностью бесплатны и открыты (MIT)**, **без платных тарифов и подписок** — оба десктопных клиента (`dabula-osx` и `dabula-desktop`) включают встроенные режимы интерфейса **Lite** (простой переключатель VPN) и **Pro** (расширенная телеметрия, split-маршрутизация, killswitch и QR-выпуск для телефонов через Sub-CA), переключаемые в один клик:

- **macOS (Apple Silicon и Intel):** **[`dabula-osx`](https://github.com/nikgrebnev/dabula-osx)** ([Релизы](https://github.com/nikgrebnev/dabula-osx/releases/latest)) — нативное приложение и иконка в строке меню на SwiftUI (100% бесплатный open-source MIT, встроенные режимы Lite и Pro)
- **Windows и Linux (`x86_64` и `arm64`):** **[`dabula-desktop`](https://github.com/nikgrebnev/dabula-desktop)** ([Релизы](https://github.com/nikgrebnev/dabula-desktop/releases/latest)) — десктопное приложение на Tauri v2 и установщики (`.exe`/`.msi`, `.deb`/`.rpm`/`.AppImage`; 100% бесплатный open-source MIT, встроенные режимы Lite и Pro)
- **Android:** **[`dabula-android`](https://github.com/nikgrebnev/dabula-android)** ([Релизы APK](https://github.com/nikgrebnev/dabula-android/releases/latest)) — мобильный VPN-клиент (APK) с подключением по QR-коду `dabula1:`
- **Встроенная веб-панель:** `http://127.0.0.1:4288` ([`vpn_panel`](docs/ru/exit-and-vpn-panel.md), без дополнительной установки)

---

## Что Dabula добавляет поверх upstream Nebula

- **Встроенный Control Plane без БД и 4-вкладочный Web Constructor (`control_plane:`):** Управляет топологией флота в `topology.yaml` (`defaults -> profiles -> nodes`) с предварительной валидацией `nebula -test`, структурным YAML diff, атомарным откатом `history/rev-NNNN.yaml`, изолированным на loopback/mesh Admin API (`X-Dabula-Admin-Token`) и отдельным контуром регистрации `bootstrap_listen` с одноразовыми токенами (`install.sh` / `install.ps1` / `docker-compose.yml`).
- **Живая синхронизация и Dead Man's Switch за 45 с (`sync_agent:`):** Опрашивает подписанные `Ed25519` бандлы и страхует обновления через `last_known_good.yml` + `pending_rollback.json`, автоматически откатывая изменения при потере связи с Control Plane в течение 45 секунд или аварийном перезапуске в Docker, `systemd` и `launchd`.
- **Ротация Sub-CA сертификатов внутри mesh:** Перегенерирует ключи локально на узле и продлевает сертификаты по mesh-сети через Proof-of-Possession (`X25519` или `ECDSA P-256`), оставляя приватный ключ корневого CA полностью в офлайне.
- **Мульти-аплинк failover и анти-DPI пробы 32 КБ (`listen.uplinks`, `bulk_probe_gate`):** Открывает до 4 независимых UDP-сокетов (`port: 0` для разных 5-tuple против DPI или `SO_MARK` для multi-WAN на Linux), определяет внешний NAT-адрес через `HostWhoami`, непрерывно замеряет RTT/потери и отправляет серии `TestRequest` объёмом 32 КБ (`30 x 1152B`), исключая 5-tuple, которые DPI/TSPU обрезает после ~16 КБ.
- **2-хоп цепочки релеев и восстановление прямого канала `"PNCH"`:** Маяки собирают метрики `link_report_interval` и рассылают компактную карту связности (`map_push_interval`) для 1-хоп (`use_map`) и 2-хоп (`chain_peers` + `use_chains`) маршрутов, а `relay_direct_retry_interval` координирует бесшовный `"PNCH"` hole punching назад на прямой UDP.
- **Встроенный gVisor Exit NAT и изоляция exit-пулов (`exit_nat`, `exit_client`, `isolated_exit_cidrs`):** Userspace L3/L4 NAT внутри непривилегированных/distroless-контейнеров (без `ip_forward` и `iptables`), двусторонний MSS clamping, честный TCP `RST`, строгий Active-Standby `exit_client` с прогревом резервных туннелей, изоляция пиров `isolated_exit_cidrs` и правила `exit_nat_only`.
- **Кроссплатформенная панель VPN и OS Killswitch (`vpn_panel`, `phone_vpn`):** Защищённый на loopback веб-интерфейс и CLI `nebula ctl vpn-*` с CSRF-защитой и полным паритетом OS-драйверов на macOS (PF killswitch, `ProcessType=Interactive`, `Nice=-10`), Linux (`netlink` + `nftables` + `systemd-resolved`) и Windows (`winipcfg` + WFP `fwpuclnt.dll`): fail-closed killswitch, перезапуск Always-On без утечек, аварийный сброс `-vpn-restore`, split-маршрутизация, выпуск QR-кодов для телефонов через Sub-CA и импорт профилей `dabula1:` / `dabula://`.
- **Egress-прокси и Proxy Router (`egress_proxy`, `proxy_router`):** SOCKS5 TCP CONNECT + HTTP CONNECT сервер, привязанный строго к overlay IP с двойной проверкой SSRF, в связке с локальным доменным роутером с режимами `lowest_rtt`/`ordered` и прогревом резервных пулов (`warm_standby`).
- **Опциональный Split-DNS (`mesh_dns:`):** Локальный резолвер `*.mesh`, который никогда не меняет `/etc/resolv.conf` и динамически добавляет `/32`/`/128` маршруты с ограниченным TTL из `domain_routes` в `exit_client`.
- **Постквантовый гибридный KEM и FEC-рукопожатия:** v2 гибридные и чисто постквантовые криптонаборы (`Ed25519-MLKEM768-MLDSA65`, `P384-MLKEM1024-MLDSA87`, `MLKEM1024-MLDSA87`), фрагментируемые в пакеты `<= 1200 B` с систематическим кодом Рида — Соломона Коши над `GF(2^8)`.
- **Двуязычные веб-интерфейсы (EN / RU):** Встроенные интерфейсы Control Plane, `vpn_panel`, `/map`, `/status` и автономный конструктор имеют переключатель языка **EN / RU** в шапке (`?lang=ru|en`, сохраняется в `localStorage`).
- **Android-клиент:** Мобильный VPN-клиент с поддержкой нескольких сетей в **[nikgrebnev/dabula-android](https://github.com/nikgrebnev/dabula-android)** ([свежие релизы APK](https://github.com/nikgrebnev/dabula-android/releases/latest)) и подключением по QR-коду `dabula1:`.

---

## Визуальный обзор

| Control Plane — Топология и флот | Интерактивная карта сети (`/map`) |
| --- | --- |
| [![Control Plane Topology & Fleet](docs/assets/cp-topology-fleet-ru.png)](docs/ru/control-plane.md) | [![Граф карты mesh-сети](docs/assets/mesh-map-graph-ru.png)](docs/ru/transport-and-tuning.md) |
| **Десктопная панель (`vpn_panel`)** | **Автономный конструктор конфигов (RU)** |
| [![Десктопная панель VPN](docs/assets/vpn-panel-main-ru.png)](docs/ru/exit-and-vpn-panel.md) | [![Автономный интерактивный конструктор конфигов](docs/assets/constructor-ru.png)](docs/ru/constructor.md) |

---

## Быстрый старт за 60 секунд

```sh
# 1. Соберите статически (Go, CGO_ENABLED=0) или скачайте с GitHub Releases
git clone https://github.com/nikgrebnev/dabula.git && cd dabula
CGO_ENABLED=0 make bin

# 2. Выпустите офлайн корневой CA и сертификаты узлов (никогда не копируйте ca.key на узлы)
./nebula-cert ca -name "example-mesh" -out-crt ca.crt -out-key ca.key
./nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "eu-fi-1" -ip "10.100.0.1/24" -groups "mesh,lighthouses"
./nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "ru-msk-1" -ip "10.100.0.11/24" -groups "mesh,ops"

# 3. Проверьте конфиг и запустите на основе примера (см. examples/scenarios/01-minimal-mesh/)
sudo ./nebula -test -config examples/scenarios/01-minimal-mesh/node-a.yml
sudo ./nebula -config examples/scenarios/01-minimal-mesh/node-a.yml
```

Подробное пошаговое развёртывание, сервисы `systemd`/`LaunchDaemon` и диагностику смотрите в руководстве **[Быстрый старт за 5 минут](docs/ru/quickstart.md)**.

---

## Карта документации

### Основные и тематические руководства (`docs/ru/`)

| Руководство | Содержание |
| --- | --- |
| [Быстрый старт за 5 минут](docs/ru/quickstart.md) | Установка/сборка, PKI, сеть из 3 узлов, `/status` и `/map`, `systemd` и macOS `LaunchDaemon` (`ProcessType=Interactive`). |
| [Обзор архитектуры](docs/ru/architecture.md) | `listen.uplinks`, 32 КБ `bulk_probe_gate`, 2-хоп цепочки релеев, gVisor `exit_nat`, двухконтурный Control Plane, PQC FEC. |
| [10 реальных сценариев](docs/ru/scenarios.md) | Готовые архитектуры от минимального mesh с BBR до флота с Control Plane и PQC. |
| [Конструкторы конфигураций](docs/ru/constructor.md) | Встроенный 4-вкладочный Web UI в Control Plane и автономный браузерный генератор ([`docs/constructor/index.html`](docs/constructor/index.html)). |
| [Control Plane, Live Sync и Split-DNS](docs/ru/control-plane.md) | Трёхуровневое наследование `topology.yaml`, Dead Man's Switch за 45 с, Sub-CA ротация, `mesh_dns`, bootstrap в 1 команду. |
| [Exit NAT, изолированные выходы и VPN Panel](docs/ru/exit-and-vpn-panel.md) | gVisor `exit_nat`, `exit_client`, `isolated_exit_cidrs`, `vpn_panel`, macOS PF killswitch, `phone_vpn` QR + `dabula-android`. |
| [Egress Proxy и Proxy Router](docs/ru/egress-proxy.md) | Overlay-only SOCKS5/HTTP CONNECT `egress_proxy` и локальный доменный `proxy_router` с резервными пулами. |
| [Транспорт, Multi-WAN, PQC и тюнинг](docs/ru/transport-and-tuning.md) | Мульти-аплинк failover, `HostWhoami`, 2-хоп `chain_peers`, FEC Рида — Соломона `GF(2^8)`, настройка Linux BBR и offload. |
| [Справочник конфигурации](docs/ru/config-reference.md) | Полный справочник секций YAML, матрица горячей перезагрузки `SIGHUP` и инварианты валидации (также см. [`examples/config.yml`](examples/config.yml)). |
| [CLI и HTTP / Metrics API](docs/ru/cli-and-api.md) | `nebula`, `nebula ctl`, `nebula-cert`, `nebula-service`, `/status`, `/map`, `/api/cp/*`, `/api/vpn/*`, метрики Prometheus. |
| [Диагностика и устранение сбоев](docs/ru/troubleshooting.md) | Разбор CUBIC vs `-P 5`/BBR, обрезки DPI после 16 КБ, залипания релеев, восстановления PF через `-vpn-restore`. |

### Готовые сценарии (`examples/scenarios/`) и инструменты

| Ресурс | Назначение |
| --- | --- |
| [`01-minimal-mesh`](examples/scenarios/01-minimal-mesh/) | Межрегиональный mesh из 3 узлов с BBR + `fq` и тюнингом буферов сокета |
| [`02-anti-dpi-multiport`](examples/scenarios/02-anti-dpi-multiport/) | Мультипортовый маяк + 3 сокета `port: 0` + пробы 32 КБ `bulk_probe_gate` |
| [`03-multi-wan-linux`](examples/scenarios/03-multi-wan-linux/) | Linux-шлюз с двумя провайдерами на `SO_MARK` + `ip rule fwmark` |
| [`04-relays-and-chains`](examples/scenarios/04-relays-and-chains/) | Взаимные 2-хоп `chain_peers`, карты связности, `nodirect` и возврат по `"PNCH"` |
| [`05-exit-vpn-gateway`](examples/scenarios/05-exit-vpn-gateway/) | gVisor `exit_nat` шлюз + `isolated_exit_cidrs` + `exit_nat_only` + Active-Standby клиент |
| [`06-desktop-vpn-panel`](examples/scenarios/06-desktop-vpn-panel/) | Рабочая станция macOS/Linux с `vpn_panel`, PF killswitch, Always-On и split-маршрутами |
| [`07-phone-vpn-subca`](examples/scenarios/07-phone-vpn-subca/) | Ограниченный Sub-CA (`sign-subca`) + выдача QR в `phone_vpn` для `dabula-android` |
| [`08-egress-proxy-router`](examples/scenarios/08-egress-proxy-router/) | Overlay SOCKS5/HTTP `egress_proxy` + локальный доменный `proxy_router` |
| [`09-control-plane-cluster`](examples/scenarios/09-control-plane-cluster/) | Встроенный `control_plane`, наследование `topology.yaml`, `sync_agent`, `mesh_dns` |
| [`10-pqc-fec-handshakes`](examples/scenarios/10-pqc-fec-handshakes/) | Гибридные сертификаты `Ed25519-MLKEM768-MLDSA65` + FEC-рукопожатия Рида — Соломона |
| [`examples/config.yml`](examples/config.yml) | Полный аннотированный эталонный файл конфигурации |
| [`docs/constructor/index.html`](docs/constructor/index.html) | Автономный офлайн/онлайн интерактивный конструктор конфигов и топологий |

### Для LLM-агентов и автоматизации

- [`llms.txt`](llms.txt) — Краткий машиночитаемый индекс возможностей, инвариантов и документации Dabula.
- [`llms-full.txt`](llms-full.txt) — Полный пакет спецификаций для агентов разработки и эксплуатации.
- [`docs/llm/cluster-deployment.ru.md`](docs/llm/cluster-deployment.ru.md) — Пошаговый playbook развёртывания для LLM (английская версия: [`docs/llm/cluster-deployment.md`](docs/llm/cluster-deployment.md)).
- [`docs/llm/config-schema.json`](docs/llm/config-schema.json) — Машиночитаемая JSON Schema для валидации конфигураций Dabula.

---

## Поддерживаемые платформы и цели сборки

- **Десктопы и серверы:** Linux (x86_64, arm64, arm, 32-bit), macOS (Apple Silicon и Intel), Windows (`nebula-service` через `make service`), FreeBSD.
- **Цели сборки:** `CGO_ENABLED=0 make bin` (текущая ОС), `make all` (все платформы), `make bin-darwin`, `make bin-windows`, `make fips140` / `make fips140 test` (режим Go FIPS 140-3 с `P256`).
- **Мобильные клиенты:** [nikgrebnev/dabula-android](https://github.com/nikgrebnev/dabula-android) (на базе `mobile/`).

---

## Структура репозитория, синхронизация с upstream и лицензия

- **Репозиторий и ветки:** Основной репозиторий `https://github.com/nikgrebnev/dabula` (ветка `main`), синхронизированный с веткой форка `dabula/v1.12`, отслеживающей upstream [`slackhq/nebula`](https://github.com/slackhq/nebula).
- **Авторство и лицензионное наследие:** Dabula основан на [Slack Nebula](https://github.com/slackhq/nebula) (созданной в Slack Technologies, Inc. Нейтом Брауном, Райаном Хьюбером и контрибьюторами) под [лицензией MIT](LICENSE) с использованием сетевых Go-компонентов под лицензиями MIT/Apache-2.0/MPL (включая gVisor netstack).
