# Быстрый старт за 5 минут

**Dabula** — отказоустойчивый форк overlay-сети [Slack Nebula](https://github.com/slackhq/nebula) (`https://github.com/nikgrebnev/dabula`, зеркальная ветка `dabula/v1.12` в `nikgrebnev/nebula`), который добавляет активный failover по нескольким аплинкам, анти-DPI зондирование 32 КБ, 2-хоп цепочки релеев, встроенный gVisor exit NAT, SOCKS5/HTTP CONNECT egress-прокси и proxy router, Control Plane без внешней БД с откатом Dead Man's Switch за 45 с, локальную панель desktop VPN, выдачу мобильных профилей через Sub-CA и постквантовые гибридные рукопожатия — всё внутри единого бинарника `nebula`.

Это руководство позволяет за пять минут поднять работающую шифрованную mesh-сеть из 3 узлов (`10.100.0.0/24`) с одним маяком (`eu-fi-1`) и двумя пирами (`ru-msk-1`, `de-fra-1`).

---

## 1. Установка Dabula

### Готовые бинарники (Linux, macOS, Windows)

Скачайте статический бинарник для вашей ОС и архитектуры и файл `SHA256SUMS` со страницы [GitHub Releases](https://github.com/nikgrebnev/dabula/releases/latest) (`dabula-linux-amd64`, `dabula-linux-arm64`, `dabula-darwin-amd64`, `dabula-darwin-arm64`, `dabula-windows-amd64.exe`), проверьте контрольную сумму и установите бинарник в `PATH` (например, `/usr/local/bin/nebula`):

```sh
curl -fsSLO https://github.com/nikgrebnev/dabula/releases/latest/download/dabula-linux-amd64
curl -fsSLO https://github.com/nikgrebnev/dabula/releases/latest/download/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
sudo install -m 0755 dabula-linux-amd64 /usr/local/bin/nebula
nebula -version
```

### Сборка из исходников (Go, `CGO_ENABLED=0`)

Dabula собирается статически без зависимостей на C:

```sh
git clone https://github.com/nikgrebnev/dabula.git
cd dabula
CGO_ENABLED=0 make bin
# Собирает ./nebula и ./nebula-cert (или используйте `make all` / `make bin-darwin` / `make bin-windows`)
sudo install -m 0755 nebula nebula-cert /usr/local/bin/
```

### Docker

Используйте мультиархитектурный образ из GHCR (`ghcr.io/nikgrebnev/dabula:latest`, включает `/nebula` и `/nebula-cert`) или соберите его локально (`make docker`) и примонтируйте `/etc/nebula` с правами `NET_ADMIN` и устройством `/dev/net/tun`:

```sh
docker run --rm --cap-add=NET_ADMIN --device=/dev/net/tun \
  -v /etc/nebula:/etc/nebula:ro \
  -p 4242:4242/udp \
  ghcr.io/nikgrebnev/dabula:latest -config /etc/nebula/config.yml
```

> **Примечание:** На контейнерных платформах, где нельзя изменять `ip_forward` или `iptables`, встроенные [`exit_nat`](scenarios.md#5-персональный-и-командный-exit-vpn-шлюз) и [`egress_proxy`](scenarios.md#8-egress-прокси-на-уровне-приложений-без-изменения-маршрутов-хоста) в Dabula продолжают работать «из коробки» без NAT-правил на хосте.

### Android (`dabula-android`)

Для смартфонов и планшетов на Android установите клиент-компаньон с поддержкой нескольких сетей из [nikgrebnev/dabula-android](https://github.com/nikgrebnev/dabula-android) ([свежие APK-релизы](https://github.com/nikgrebnev/dabula-android/releases/latest)) и отсканируйте QR-код `dabula1:` или откройте ссылку `dabula://import?p=...`, выданную в `vpn_panel` (см. [Сценарий 7](scenarios.md#7-мобильные-устройства-и-android-с-sub-ca)).

---

## 2. Генерация CA и сертификатов узлов

Создайте центр сертификации (CA) на доверенной офлайн- или админ-машине. **Никогда не копируйте `ca.key` на узлы mesh-сети.**

```sh
mkdir -p pki && cd pki

# 1. Корневой CA (срок действия 5 лет)
nebula-cert ca -name "example-mesh" -duration 43800h -out-crt ca.crt -out-key ca.key

# 2. Подпись сертификатов маяка и двух пиров
nebula-cert sign -ca-crt ca.crt -ca-key ca.key \
  -name "eu-fi-1" -ip "10.100.0.1/24" -groups "mesh,lighthouses" \
  -out-crt eu-fi-1.crt -out-key eu-fi-1.key

nebula-cert sign -ca-crt ca.crt -ca-key ca.key \
  -name "ru-msk-1" -ip "10.100.0.11/24" -groups "mesh,ops" \
  -out-crt ru-msk-1.crt -out-key ru-msk-1.key

nebula-cert sign -ca-crt ca.crt -ca-key ca.key \
  -name "de-fra-1" -ip "10.100.0.12/24" -groups "mesh,ops" \
  -out-crt de-fra-1.crt -out-key de-fra-1.key
```

Если вы хотите генерировать закрытые ключи локально на каждом целевом хосте, чтобы приватный ключ никогда не передавался по сети, используйте встроенный флаг `-keygen` в самом `nebula` (отдельный бинарник `nebula-cert` на целевом узле не требуется):

```sh
# На целевом хосте:
nebula -keygen -out-key /etc/nebula/ru-msk-1.key -out-pub /etc/nebula/ru-msk-1.pub

# На хосте с CA подпишите публичный ключ:
nebula-cert sign -ca-crt ca.crt -ca-key ca.key \
  -name "ru-msk-1" -ip "10.100.0.11/24" -groups "mesh,ops" \
  -in-pub ru-msk-1.pub -out-crt ru-msk-1.crt
```

---

## 3. Минимальные конфигурации

Скопируйте `/etc/nebula/ca.crt`, `<node>.crt` и `<node>.key` (`chmod 0600`) на каждый хост. Готовые файлы лежат в [`examples/scenarios/01-minimal-mesh/`](../../examples/scenarios/01-minimal-mesh/).

### Маяк (`eu-fi-1` — `10.100.0.1`, публичный `198.51.100.10:4242`)

```yaml
# /etc/nebula/config.yml (eu-fi-1)
pki:
  ca: /etc/nebula/ca.crt
  cert: /etc/nebula/eu-fi-1.crt
  key: /etc/nebula/eu-fi-1.key

static_host_map: {}

lighthouse:
  am_lighthouse: true
  interval: 60
  link_report_interval: 15s
  map_push_interval: 15s

listen:
  host: 0.0.0.0
  port: 4242

punchy:
  punch: true
  respond: true

tun:
  disabled: false
  dev: nebula0
  mtu: 1380

timers:
  path_probe_interval: 30s

status:
  listen: 127.0.0.1:4280

firewall:
  outbound_action: drop
  inbound_action: drop
  outbound:
    - port: any
      proto: any
      host: any
  inbound:
    - port: any
      proto: icmp
      host: any
```

### Пир A (`ru-msk-1` — `10.100.0.11`) и пир B (`de-fra-1` — `10.100.0.12`)

Оба пира указывают `10.100.0.1` в `static_host_map` и `lighthouse.hosts` (полные файлы: [`node-a.yml`](../../examples/scenarios/01-minimal-mesh/node-a.yml) и [`node-b.yml`](../../examples/scenarios/01-minimal-mesh/node-b.yml)):

```yaml
# /etc/nebula/config.yml (ru-msk-1; для de-fra-1 замените cert и key)
pki:
  ca: /etc/nebula/ca.crt
  cert: /etc/nebula/ru-msk-1.crt
  key: /etc/nebula/ru-msk-1.key

static_host_map:
  "10.100.0.1": ["198.51.100.10:4242"]

lighthouse:
  am_lighthouse: false
  interval: 60
  hosts:
    - "10.100.0.1"
  link_report_interval: 15s

listen:
  host: 0.0.0.0
  port: 4242

punchy:
  punch: true
  respond: true

tun:
  disabled: false
  dev: nebula0
  mtu: 1380

timers:
  path_probe_interval: 30s

status:
  listen: 127.0.0.1:4280

firewall:
  outbound_action: drop
  inbound_action: drop
  outbound:
    - port: any
      proto: any
      host: any
  inbound:
    - port: any
      proto: icmp
      host: any
    - port: 22
      proto: tcp
      group: ops
```

---

## 4. Проверка и запуск

Перед стартом всегда проверяйте синтаксис конфигурации, привязки PKI и ограничения слушателей:

```sh
sudo nebula -test -config /etc/nebula/config.yml
```

Запустите Dabula в foreground-режиме, чтобы проконтролировать первые рукопожатия:

```sh
sudo nebula -config /etc/nebula/config.yml
```

---

## 5. Проверка связности и диагностика

1. **Overlay ICMP ping** с `ru-msk-1` (`10.100.0.11`) до `eu-fi-1` и `de-fra-1`:
   ```sh
   ping -c 4 10.100.0.1
   ping -c 4 10.100.0.12
   ```
2. **Инспекция через CLI control socket:**
   ```sh
   sudo nebula ctl list-hostmap
   sudo nebula ctl print-tunnel -vpn-ip 10.100.0.12
   ```
3. **Встроенная веб-диагностика (`/status` и `/map`):**
   Откройте `http://127.0.0.1:4280/status` (или запросите `http://127.0.0.1:4280/status.json`), чтобы увидеть актуальные RTT пиров, потери пакетов, активный путь (`direct` или `relay`) и аплинки. На маяках и узлах с включённым `lighthouse.map_push_interval` откройте `http://127.0.0.1:4280/map` для интерактивного графа mesh-сети и матрицы путей.

> **Язык интерфейса (EN / RU):** Все встроенные веб-интерфейсы Dabula (`Control Plane`, `vpn_panel`, `/map`, `/status`) оснащены переключателем **EN / RU** в шапке страницы (поддерживается параметр `?lang=ru|en`, выбор сохраняется в `localStorage`).

![Обзор /status в Dabula: активные пиры, пути, RTT/потери и карточки подсистем](../assets/status-overview.png)

![Интерактивный граф топологии mesh-сети /map в Dabula](../assets/mesh-map-graph.png)

---

## 6. Запуск как системного сервиса

Готовые описания сервисов поставляются в [`examples/service_scripts/`](../../examples/service_scripts/).

### Linux (`systemd`)

```sh
sudo install -m 0644 examples/service_scripts/nebula.service /etc/systemd/system/nebula.service
sudo systemctl daemon-reload
sudo systemctl enable --now nebula
sudo systemctl status nebula
```

Юнит `nebula.service` задаёт `Type=notify`, `Nice=-10` (keepalive-пакеты и path probes остаются отзывчивыми даже под высокой нагрузкой CPU) и `ExecReload=/bin/kill -HUP $MAINPID`.

### macOS (`LaunchDaemon`)

Установите [`examples/service_scripts/nebula.plist`](../../examples/service_scripts/nebula.plist) в `/Library/LaunchDaemons/net.defined.nebula.plist`:

```sh
sudo chown root:wheel /Library/LaunchDaemons/net.defined.nebula.plist
sudo chmod 644 /Library/LaunchDaemons/net.defined.nebula.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/net.defined.nebula.plist

# Проверьте приоритет (НЕ должен быть Background QoS / PRI 4T):
ps -eo pid,ni,pri,comm | grep '[n]ebula'
```

> **Критическое предупреждение для macOS (`ProcessType=Interactive`, `Nice=-10`):**
> Никогда не запускайте Dabula с `<key>ProcessType</key><string>Background</string>` на macOS (особенно на Apple Silicon). Режим Background QoS (`PRI 4T`) привязывает демон к Efficiency-ядрам и троттлит планировщик горутин под нагрузкой хоста, что вызывает многосекундные зависания, потери UDP-пакетов на приёме, таймауты `path_probe`/`bulk_probe` и ложные переключения `exit_client`. Всегда сохраняйте `ProcessType=Interactive` и `Nice=-10`.

### Сервис Windows

Используйте отдельную обёртку `nebula-service` (`make service`) для установки и управления службой Windows:

```powershell
nebula-service.exe -service install -config C:\nebula\config.yml
nebula-service.exe -service start
```

---

## 7. Следующие шаги

- **[Обзор архитектуры](architecture.md):** Устройство мульти-аплинк сокетов, 2-хоп цепочек релеев, gVisor `exit_nat`, двухконтурного Control Plane и PQC FEC-рукопожатий.
- **[10 реальных сценариев](scenarios.md):** Готовые конфигурации для анти-DPI multi-port, dual-WAN на Linux, exit-шлюзов, macOS VPN Panel, смартфонов Android, proxy router, кластера Control Plane и PQC.
- **[Конструкторы конфигураций](constructor.md):** Визуальное проектирование топологии и экспорт валидных конфигов через встроенный интерфейс Control Plane или автономный браузерный конструктор.
- **[Диагностика и устранение сбоев](troubleshooting.md):** Разбор разницы между одним потоком и `-P 5` при BBR, отсечений DPI на 16 КБ, «залипания» на релее и восстановления macOS PF.
