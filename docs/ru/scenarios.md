# 10 реальных сценариев Dabula

Каждый сценарий ниже содержит постановку задачи, схему архитектуры, готовый фрагмент конфигурации со ссылкой на [`examples/scenarios/`](../../examples/scenarios/), команды проверки и практические нюансы. Во всех примерах используются синтетические адреса (`10.100.0.0/24`, `198.51.100.x`, `203.0.113.x`, `cp.example.com`).

---

## 1. Минимальный межрегиональный mesh и настройка производительности канала

- **Файлы:** [`examples/scenarios/01-minimal-mesh/`](../../examples/scenarios/01-minimal-mesh/) ([`lighthouse.yml`](../../examples/scenarios/01-minimal-mesh/lighthouse.yml), [`node-a.yml`](../../examples/scenarios/01-minimal-mesh/node-a.yml), [`node-b.yml`](../../examples/scenarios/01-minimal-mesh/node-b.yml))

### Задача

При соединении хостов между регионами (например, `ru-msk-1` ↔ `de-fra-1` через `eu-fi-1`) однопоточный TCP часто работает подозрительно медленно (`iperf3` показывает ~20–30 Мбит/с, хотя `iperf3 -P 5` разгоняется до 100–150+ Мбит/с). На WAN-трассе с RTT 30–60 мс и даже **~0.1% фоновых потерь пакетов** стандартный для Linux алгоритм TCP **CUBIC** режет окно перегрузки вдвое при каждой потере внутри единого шифрованного UDP-туннеля, тогда как параллельные потоки суммируют независимые окна.

### Краткая архитектура

- Один маяк (`eu-fi-1`, `10.100.0.1`) и два пира (`ru-msk-1` `10.100.0.11`, `de-fra-1` `10.100.0.12`).
- Увеличенные UDP-буферы сокета (`read_buffer: 4194304`, `write_buffer: 4194304`), `tun.tx_queue: 5000`, `tun.mtu: 1380`.
- Управление перегрузкой TCP на Linux-хостах переведено на **`bbr` + `fq`** pacing (BBR оценивает пропускную способность узкого места и min-RTT вместо обрушения `cwnd` на случайных потерях ~0.1%).

### Ключевые YAML и sysctl

```yaml
listen:
  host: 0.0.0.0
  port: 4242
  read_buffer: 4194304
  write_buffer: 4194304
tun:
  dev: nebula0
  mtu: 1380
  tx_queue: 5000
timers:
  path_probe_interval: 30s
  path_probe_margin: 10ms
```

Включите BBR + `fq` и увеличьте лимиты UDP-буферов ядра на Linux-пирах:

```sh
sudo sysctl -w net.core.default_qdisc=fq
sudo sysctl -w net.ipv4.tcp_congestion_control=bbr
sudo sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216
```

### Проверка

```sh
sudo nebula -test -config examples/scenarios/01-minimal-mesh/node-a.yml
ping -c 4 10.100.0.12
# Сравните однопоточный CUBIC и BBR внутри туннеля:
iperf3 -c 10.100.0.12 -t 10 -C bbr
```

### Важные нюансы

- Для двусторонних передач включайте BBR на **обоих** хостах — отправителе и получателе.
- См. [Диагностика — пропускная способность и асимметрия](troubleshooting.md#2-диагностика-пропускной-способности-и-асимметрии-скорости) о том, почему попакетное расщепление по нескольким UDP-портам ухудшает TCP.

---

## 2. Обход обрывов UDP-потоков DPI после 16 КБ на 5-tuple

- **Файлы:** [`examples/scenarios/02-anti-dpi-multiport/`](../../examples/scenarios/02-anti-dpi-multiport/) ([`lighthouse-multiuplink.yml`](../../examples/scenarios/02-anti-dpi-multiport/lighthouse-multiuplink.yml), [`node-multiport.yml`](../../examples/scenarios/02-anti-dpi-multiport/node-multiport.yml))

### Задача

Stateful DPI/TSPU нередко пропускают короткие UDP keepalive и рукопожатия либо первые ~16 КБ трафика на порту `:4242`, после чего молча блокируют данный 5-tuple. Мелкие 16-байтовые path probes продолжают показывать `0%` потерь, тогда как реальный TCP и объёмный трафик полностью зависают.

### Краткая архитектура

- Уведите маяк со стандартного UDP `:4242` на несколько пользовательских портов (`51821`, `51822`, `51823`).
- Настройте `listen.uplinks` на клиентских узлах с **3 эфемерными сокетами (`port: 0`)** и **`routines: 1`**, чтобы каждый аплинк открывал независимый случайный порт источника (отдельный 5-tuple).
- Включите `timers.bulk_probe_interval: 2m` и `timers.bulk_probe_gate: true`: Dabula будет отправлять серии `TestRequest` по 32 КБ (`30 x 1152B`) на каждый путь и автоматически исключать пути со статусом `bulk=cut` или `bulk=fail`.

### Ключевой YAML

```yaml
routines: 1
listen:
  read_buffer: 4194304
  write_buffer: 4194304
  uplinks:
    - {name: p1, host: 0.0.0.0, port: 0}
    - {name: p2, host: 0.0.0.0, port: 0}
    - {name: p3, host: 0.0.0.0, port: 0}
timers:
  path_probe_interval: 20s
  bulk_probe_interval: 2m
  bulk_probe_gate: true
```

### Проверка

```sh
# Запустить немедленный прогон 32 КБ по всем активным пирам:
curl -s -X POST http://127.0.0.1:4280/bulk-test | jq .
# Или открыть матрицу путей и колонку Bulk по адресу http://127.0.0.1:4280/map
```

![Матрица /map в Dabula со статусом массовых проб 32 КБ и обходами через релеи](../assets/mesh-map-matrix-bulk.png)

### Важные нюансы

- `listen.uplinks` **требует `routines: 1`** (конфиг с `routines > 1` отклоняется при старте и `-test`).
- На маяке (`am_lighthouse: true`) порт `listen.uplinks[0].port` **должен быть фиксированным (> 0)** — `port: 0` для `uplinks[0]` запрещён.

---

## 3. Multi-WAN Linux-сервер с двумя провайдерами

- **Файлы:** [`examples/scenarios/03-multi-wan-linux/`](../../examples/scenarios/03-multi-wan-linux/) ([`node-dual-wan.yml`](../../examples/scenarios/03-multi-wan-linux/node-dual-wan.yml), [`policy-routing.sh`](../../examples/scenarios/03-multi-wan-linux/policy-routing.sh))

### Задача

У Linux-шлюза (`office-gw`) есть два физических провайдера (`eth0` через `198.51.100.1`, `eth1` через `203.0.113.1`). При одном UDP-сокете Nebula весь исходящий трафик идёт по единому маршруту по умолчанию, второй провайдер простаивает, а деградация первого приводит к простою сети.

### Краткая архитектура

- Опишите два аплинка в `listen.uplinks`, пометив каждый сокет отдельной меткой Linux `SO_MARK` (`"0x65"` и `"0x66"`).
- Свяжите эти метки с таблицами policy routing `ip rule fwmark` (`101` и `102`) в [`policy-routing.sh`](../../examples/scenarios/03-multi-wan-linux/policy-routing.sh).
- Вторичные аплинки определяют свой внешний NAT-адрес `ip:port` через `HostWhoami` и анонсируют оба аплинка пирам; `path_probe_interval` автоматически закрепляет трафик на более быстром и стабильном провайдере.

### Ключевой YAML и команды маршрутизации

```yaml
routines: 1
listen:
  uplinks:
    - {name: isp1, host: 0.0.0.0, port: 4242, mark: "0x65"}
    - {name: isp2, host: 0.0.0.0, port: 4243, mark: "0x66"}
timers:
  path_probe_interval: 15s
  bulk_probe_gate: true
```

```sh
sudo sh examples/scenarios/03-multi-wan-linux/policy-routing.sh
sudo nebula -test -config examples/scenarios/03-multi-wan-linux/node-dual-wan.yml
```

### Проверка

```sh
ip rule show
curl -s http://127.0.0.1:4280/status.json | jq '.uplinks, .peers[].paths'
```

### Важные нюансы

- Установка `SO_MARK` требует `CAP_NET_ADMIN` (или запуска от root).
- Держите `rp_filter` в мягком режиме (`net.ipv4.conf.all.rp_filter=2`) на dual-WAN интерфейсах Linux, чтобы асимметричные входящие ответы не отбрасывались проверкой обратного пути.

---

## 4. Релеи, 2-хоп цепочки релеев и автоматический возврат на прямой канал

- **Файлы:** [`examples/scenarios/04-relays-and-chains/`](../../examples/scenarios/04-relays-and-chains/) ([`relay-a.yml`](../../examples/scenarios/04-relays-and-chains/relay-a.yml), [`relay-b.yml`](../../examples/scenarios/04-relays-and-chains/relay-b.yml), [`client-chains.yml`](../../examples/scenarios/04-relays-and-chains/client-chains.yml))

### Задача

Жёсткий NAT или региональные блокировки могут разорвать как прямой UDP, так и прямую связность через одиночный релей. При этом после перехода на релей стандартная Nebula склонна «залипать» на нём даже после восстановления прямого канала.

### Краткая архитектура

- Оба релея `relay-a` (`10.100.0.2`) и `relay-b` (`10.100.0.3`) включают `relay.am_relay: true` и перечисляют друг друга в `relay.chain_peers`.
- Маяки агрегируют статистику `link_report_interval` и рассылают карту связности (`map_push_interval`).
- Узел `us-nyc-1` включает `relay.use_map: true` (1-хоп обходы) и `relay.use_chains: true` (2-хоп резерв `Relay A -> Relay B`, когда недоступны ни прямой канал, ни 1-хоп), а также `timers.relay_direct_retry_interval: 3m` для бесшовного координированного восстановления прямого канала по `"PNCH"`.
- Опциональная **nodirect**-изоляция через `lighthouse.remote_allow_list` блокирует прямой UDP к заданному underlay IP, сохраняя связь через релей (на маяке при необходимости хранения/выдачи такого IP без прямого hole punching используйте пару с `lighthouse.serve_allow_list`).

### Ключевой YAML

```yaml
# На Relay A (10.100.0.2) и симметрично на Relay B (10.100.0.3):
relay:
  am_relay: true
  low_mtu: false       # задайте true на релеях с узким MTU, чтобы карта обходов их пропускала
  use_map: true
  chain_peers: ["10.100.0.3"]

# На клиентском узле:
relay:
  use_relays: true
  use_map: true
  use_chains: true
  relays: ["10.100.0.2", "10.100.0.3"]
timers:
  path_probe_interval: 20s
  path_probe_spread: 15
  relay_direct_retry_interval: 3m
```

### Проверка

```sh
sudo nebula ctl print-relays
curl -s http://127.0.0.1:4280/map.json | jq '.detours'
```

### Важные нюансы

- `chain_peers` должен быть **взаимным**: оба релея обязаны включить `am_relay: true` и указать overlay IP партнёра в `chain_peers`.
- Если задан `timers.rehandshake_interval > 0`, он перекрывает `relay_direct_retry_interval`; предпочитайте `relay_direct_retry_interval`, так как `"PNCH"` проверяет прямой UDP, не разрывая рабочий релейный туннель.

---

## 5. Персональный и командный Exit VPN-шлюз

- **Файлы:** [`examples/scenarios/05-exit-vpn-gateway/`](../../examples/scenarios/05-exit-vpn-gateway/) ([`lighthouse-isolated.yml`](../../examples/scenarios/05-exit-vpn-gateway/lighthouse-isolated.yml), [`exit-node.yml`](../../examples/scenarios/05-exit-vpn-gateway/exit-node.yml), [`client-exit.yml`](../../examples/scenarios/05-exit-vpn-gateway/client-exit.yml))

### Задача

Развёртывание персонального или командного exit VPN-шлюза на VPS или в контейнере обычно требует `net.ipv4.ip_forward=1`, правил `iptables`/`nftables` `MASQUERADE`, подрезки `TCPMSS` и тщательной настройки файрвола, чтобы недоверенные VPN-гости не могли проникнуть в локальную сеть шлюза или к другим пирам.

### Краткая архитектура

- **Exit-узел (`de-fra-1`, `10.100.0.21`):** Запускает встроенный gVisor `exit_nat` (`enabled: true`). Сертификат подписывается с `-unsafe-networks "0.0.0.0/0,::/0"`. Если не переопределять `deny_cidrs`, RFC1918/CGNAT/link-local/ULA за exit-узлом заблокированы по умолчанию.
- **Нулевой латеральный доступ (`isolated_exit_cidrs` + `exit_nat_only`):** Пиры из `isolated_exit_cidrs` (`10.100.0.128/25`) не могут общаться с обычными пирами mesh — доступны только `isolated_exit_allowed_targets` (`10.100.0.1`, `10.100.0.21`, `10.100.0.22`). Правила inbound с `exit_nat_only: true` гарантируют, что трафик уходит строго в `exit_nat` и никогда не достигает локального TUN и сервисов exit-хоста.
- **Клиент (`laptop-alice`):** Использует строго одиночный Active-Standby `exit_client` с `standby_warmup_count: 2` (`standby_warmup_interval: 20s`), благодаря чему переключение при отказе занимает 0 RTT на рукопожатие. Дополнительно можно комбинировать `default_action: direct` (`direct_mode: userspace`) и `route_sets` (списки CIDR или GeoIP MMDB), направляя нужные страны и заблокированные префиксы в `exit_group`.

### Ключевой YAML

```yaml
# На exit-узле:
exit_nat:
  enabled: true
  icmp_enabled: true
firewall:
  inbound:
    - port: any
      proto: any
      group: exit-guests
      local_cidr: 0.0.0.0/0
      exit_nat_only: true

# На клиенте:
exit_client:
  default_enabled: true
  exits: ["10.100.0.21", "10.100.0.22"]
  auto_failover: true
  standby_warmup_interval: 20s
  standby_warmup_count: 2
```

### Проверка

```sh
sudo nebula ctl vpn-status
sudo nebula ctl vpn-external-ip
curl -s http://127.0.0.1:4280/status.json | jq '.exitNat, .exitClient'
```

### Важные нюансы

- `exit_nat` — это userspace-стек gVisor, рассчитанный на персональный/командный exit VPN (десятки и сотни Мбит/с на ядро), а не на 10G-маршрутизацию дата-центров.
- При включении `isolated_exit_cidrs` задавайте его согласованно и на маяках, и на exit-узлах, чтобы изоляция действовала на всех маршрутах.

---

## 6. Рабочая станция с локальной панелью VPN Panel

- **Файлы:** [`examples/scenarios/06-desktop-vpn-panel/`](../../examples/scenarios/06-desktop-vpn-panel/) ([`macos-client.yml`](../../examples/scenarios/06-desktop-vpn-panel/macos-client.yml), [`linux-client.yml`](../../examples/scenarios/06-desktop-vpn-panel/linux-client.yml))

### Задача

Пользователю рабочей станции нужны переключение exit-узла в 1 клик, split-маршрутизация, fail-closed PF killswitch на macOS при смене Wi-Fi/Ethernet, перезапуск демона без утечек и надёжное восстановление после сбоя.

### Краткая архитектура

- `vpn_panel` слушает строго loopback (`127.0.0.1:4288`; не-loopback адреса отклоняются при старте и `-test`), проверяет заголовки `Host`/`Origin` и защищает все `POST`-эндпоинты 32-байтным токеном процесса `X-Nebula-Token`.
- На macOS (`LaunchDaemon` с **`ProcessType=Interactive`** и **`Nice=-10`**) параметр `vpn_panel.always_on: true` сохраняет политику в `<state_dir>/desired.json` (`0600`) и удерживает PF killswitch между перезапусками демона без единого утекшего пакета.
- Все действия панели доступны и из CLI через `nebula ctl vpn-on`, `vpn-off`, `vpn-exit`, `vpn-split-add` и `vpn-status`.

### Ключевой YAML и команды

```yaml
vpn_panel:
  enabled: true
  always_on: true
  listen: 127.0.0.1:4288
  state_dir: /var/run/nebula-vpn-panel
  dns: ["1.1.1.1", "8.8.8.8"]
  bypass_cidrs: ["192.168.0.0/24", "172.20.0.0/16"]
```

```sh
# Откройте http://127.0.0.1:4288/ в браузере или управляйте из CLI:
sudo nebula ctl vpn-on -exits 10.100.0.21,10.100.0.22 -exit 10.100.0.21 -killswitch -always-on -dns
sudo nebula ctl vpn-split-add -cidr 192.168.10.0/24 -direct -comment "office LAN"
# Аварийный сброс killswitch/PF/DNS при остановленном демоне:
sudo nebula -vpn-restore -config /etc/nebula/config.yml
```

![Локальный интерфейс vpn_panel: выбор exit-узла, флаги Killswitch/Always-On, split-маршрутизация и телеметрия канала](../assets/vpn-panel-main-ru.png)

### Важные нюансы

- **Просадка планировщика macOS:** Запуск с `ProcessType=Background` зажимает Nebula на Efficiency-ядрах (`PRI 4T`). Всегда указывайте `ProcessType=Interactive` и `Nice=-10` в plist.
- Выключение **VPN OFF** в верхней панели оставляет **Killswitch** активным до тех пор, пока вы явно не отключите Killswitch или не выполните `nebula ctl vpn-off`.

---

## 7. Мобильные устройства и Android с Sub-CA

- **Файлы:** [`examples/scenarios/07-phone-vpn-subca/`](../../examples/scenarios/07-phone-vpn-subca/) ([`phone-issuer.yml`](../../examples/scenarios/07-phone-vpn-subca/phone-issuer.yml), [`subca-setup.sh`](../../examples/scenarios/07-phone-vpn-subca/subca-setup.sh))

### Задача

Выдача доступов для смартфонов iOS/Android не должна требовать хранения приватного ключа корневого CA на админском ноутбуке или exit-сервере, а также ручного копирования сертификатов и конфигов по SCP.

### Краткая архитектура

- Выпустите ограниченный Subordinate CA (`nebula-cert sign-subca`), строго привязанный к пулу телефонов (`10.100.0.128/26`), exit-сетям (`0.0.0.0/0`) и группам (`phones,exit-guests`), после чего уберите `ca.key` в офлайн.
- Включите `phone_vpn:` рядом с `vpn_panel:` на рабочей станции администратора (или выделенном узле выдачи).
- Выпускайте, переименовывайте, перевыпускайте и отзывайте телефоны прямо из `vpn_panel` → **Phones**. Каждый выпущенный профиль получает зашифрованный/подписанный QR `dabula1:...` и deep link `dabula://import?p=...` для **[dabula-android](https://github.com/nikgrebnev/dabula-android)** (с поддержкой нескольких сетей) или импорта на десктоп в `vpn_panel`.

### Ключевые команды и YAML

```sh
sh examples/scenarios/07-phone-vpn-subca/subca-setup.sh
```

```yaml
phone_vpn:
  enabled: true
  state_file: /var/lib/dabula/phones.json
  issuer_cert: /etc/nebula/phone-subca.crt
  issuer_key: /etc/nebula/phone-subca.key
  root_ca_cert: /etc/nebula/ca.crt
  pool_cidr: "10.100.0.128/26"
  default_ttl: 8760h
  admin_groups: ["phone-admins"]
  exits: ["10.100.0.21", "10.100.0.22"]
```

### Проверка

Откройте `http://127.0.0.1:4288/`, выпустите `phone-alice`, отсканируйте полученный QR в `dabula-android` и убедитесь, что `phone-alice` появился в `nebula ctl list-hostmap` на `10.100.0.21`.

![Выпуск QR-профиля телефона и панель импорта dabula:// в vpn_panel](../assets/vpn-panel-phones-import.png)

### Важные нюансы

- Все маяки и exit-узлы должны доверять цепочке Sub-CA (`pki.ca` должен включать и `ca.crt`, и `phone-subca.crt`, как в `ca-bundle.crt`).
- Отзыв телефона обновляет список отзыва (`POST /api/phones/revoke` + `Sync`) без какого-либо обращения к офлайн-ключу корневого CA.

---

## 8. Egress-прокси на уровне приложений без изменения маршрутов хоста

- **Файлы:** [`examples/scenarios/08-egress-proxy-router/`](../../examples/scenarios/08-egress-proxy-router/) ([`egress-proxy-node.yml`](../../examples/scenarios/08-egress-proxy-router/egress-proxy-node.yml), [`local-proxy-router.yml`](../../examples/scenarios/08-egress-proxy-router/local-proxy-router.yml))

### Задача

Нужно направлять браузеры, CLI-утилиты или Docker-контейнеры на `ru-msk-1` в интернет через `de-fra-1` или `us-nyc-1` по доменам — без изменения маршрута по умолчанию на хосте, правки DNS, выдачи `-unsafe-networks 0.0.0.0/0` в сертификатах и без сторонних прокси-демонов (`3proxy`, `gost`, `xray`).

### Краткая архитектура

- **Удалённый exit (`de-fra-1`):** `egress_proxy` слушает строго свой overlay IP (`10.100.0.21:4289`), обслуживая SOCKS5 TCP CONNECT и HTTP CONNECT с двойной защитой от SSRF.
- **Локальный клиент (`ru-msk-1`):** `proxy_router` слушает `127.0.0.1:4290` (умный роутер по доменам и `cidrs`/`route_sets` с опциональным ленивым DNS-закреплением `match_resolved_ip: true`) и выделенные порты по пулам (`4291` -> `eu_egress`, `4292` -> `us_egress`), держит до 2 прогретых резервных туннелей на пул (`warm_standby: true`), выбирает upstream по `lowest_rtt` или `ordered` и замыкает собственные пулы локально.

### Ключевой YAML

```yaml
# На egress-узле (10.100.0.21):
egress_proxy:
  enabled: true
  listen: "10.100.0.21:4289"
  allow_socks5: true
  allow_http_connect: true

# На клиентском узле (10.100.0.11):
proxy_router:
  enabled: true
  pools:
    eu_egress:
      strategy: lowest_rtt
      warm_standby: true
      upstreams: ["10.100.0.21:4289", "10.100.0.22:4289"]
  listeners:
    - listen: "127.0.0.1:4290"
      default_action: direct
      rules:
        - pool: eu_egress
          domains: ["example.org"]
    - listen: "127.0.0.1:4291"
      default_pool: eu_egress
```

### Проверка

```sh
curl --socks5-hostname 127.0.0.1:4291 https://ifconfig.me
curl -x http://127.0.0.1:4290 https://example.org -I
curl -s http://127.0.0.1:4280/status.json | jq '.proxyRouter'
```

### Важные нюансы

- `egress_proxy.listen` должен совпадать с собственным overlay IP узла (привязка к `0.0.0.0` отклоняется).
- Всегда используйте `--socks5-hostname` (SOCKS5 `ATYP 0x03`) или HTTP `CONNECT` с доменным именем, чтобы DNS разрешался на удалённом exit-узле и не утекал локально.

---

## 9. Продакшен-флот со встроенным Control Plane

- **Файлы:** [`examples/scenarios/09-control-plane-cluster/`](../../examples/scenarios/09-control-plane-cluster/) ([`cp-node.yml`](../../examples/scenarios/09-control-plane-cluster/cp-node.yml), [`topology.yaml`](../../examples/scenarios/09-control-plane-cluster/topology.yaml), [`managed-node.yml`](../../examples/scenarios/09-control-plane-cluster/managed-node.yml))

### Задача

Ручное сопровождение десятков `config.yml` по разным регионам чревато опечатками, которые отрезают SSH или ломают туннели, а ручная ротация сертификатов по всему флоту отнимает время и легко даёт сбои.

### Краткая архитектура

- **Control Plane без БД (`control_plane:`):** Компилирует `topology.yaml` (`defaults -> profiles -> nodes`), валидирует каждый сгенерированный конфиг перед сохранением, ведёт атомарные снимки `history/rev-NNNN.yaml` и отдаёт 4-вкладочный Web Constructor UI на изолированном Admin-контуре (`control_plane.listen`).
- **Регистрация в 1 команду (`bootstrap_listen`):** Отдаёт одноразовые SHA-256 токены (`install.sh` / `install.ps1` / `docker-compose.yml`), проверяет `SHA256SUMS` бинарника, генерирует ключи локально через `nebula -keygen` и применяет конфиг командой `nebula -enroll-apply`.
- **Безопасный Live Sync + Dead Man's Switch за 45 с (`sync_agent:`):** Опрашивает подписанные `Ed25519` бандлы; сохраняет `last_known_good.yml` и `pending_rollback.json`, автоматически откатываясь, если связь с Control Plane не подтверждена в течение `45s` или процесс упал при запуске.
- **Ротация сертификатов внутри mesh, Split-DNS и зеркало `route_sets`:** `auto_renew: true` обновляет ключи локально через Sub-CA Proof-of-Possession; `mesh_dns:` разрешает `*.mesh` локально, не трогая `/etc/resolv.conf`; `route_set_sources` зеркалирует и подписывает Ed25519 списки CIDR/MMDB (`"dabula-routeset-manifest-v1\n"`) для fail-closed доставки узлам и мобильным клиентам.

### Ключевые команды

```sh
# 1. Запустите узел Control Plane + Lighthouse
sudo nebula -config examples/scenarios/09-control-plane-cluster/cp-node.yml

# 2. Выпустите bootstrap-токен в UI Control Plane (или Admin API) и подключите новый хост:
curl -fsSL 'https://cp.example.com/bootstrap/install.sh' | sudo sh -s -- --token '<one-time-token>'
```

![Вкладка Control Plane Topology & Fleet со статусами ревизий узлов и bootstrap-действиями](../assets/cp-topology-fleet.png)

### Важные нюансы

- Никогда не выставляйте `control_plane.listen` в публичный интернет; оставляйте Admin/Sync на loopback или mesh IP (`10.100.0.1:4299`) и публикуйте за TLS только `bootstrap_listen` (`https://cp.example.com`).
- При использовании `control_plane.ca_cert` + `ca_key` + `root_ca_cert` (режим Sub-CA) приватный ключ корневого CA полностью остаётся в офлайне.

---

## 10. Постквантовые гибридные сертификаты и помехоустойчивые FEC-рукопожатия

- **Файлы:** [`examples/scenarios/10-pqc-fec-handshakes/`](../../examples/scenarios/10-pqc-fec-handshakes/) ([`pqc-node.yml`](../../examples/scenarios/10-pqc-fec-handshakes/pqc-node.yml))

### Задача

Защита долгоживущего трафика mesh-сети от атак «сохрани сейчас — расшифруй потом» требует гибридного постквантового обмена ключами (`ML-KEM-768` + `X25519`) и подписей (`ML-DSA-65` + `Ed25519`). Однако PQC-сертификаты и пакеты рукопожатия занимают несколько килобайт — обычная IP-фрагментация вызывает тихие таймауты рукопожатия за строгими NAT, файрволами и по IPv6.

### Краткая архитектура

- Выпустите гибридный v2 PQC CA и сертификаты узлов с `-curve Ed25519-MLKEM768-MLDSA65` (либо FIPS-совместимым `P384-MLKEM1024-MLDSA87` или чисто постквантовым `MLKEM1024-MLDSA87`).
- Dabula автоматически нарезает рукопожатия `IX1MLKEM` (`ix1_mlkem`) на пакеты `<= 1200 B` (`1232 B` через релей) с систематическим FEC-кодом Рида — Соломона Коши над `GF(2^8)`.
- `handshakes.repair_delay` (по умолчанию `try_interval / 10`, например `15ms`) задерживает ремонтные символы чуть позади информационных, чтобы групповая потеря хвоста не уничтожила оба набора; при повторах отправляются свежие неиспользованные индексы, которые комбинируются на приёмнике.

### Ключевые команды и YAML

```sh
# 1. Создайте гибридный PQC корневой CA и сертификаты узлов (v2 включается автоматически для гибридных кривых)
nebula-cert ca -curve Ed25519-MLKEM768-MLDSA65 -name "example-mesh-pq" \
  -out-crt pqc-ca.crt -out-key pqc-ca.key

nebula-cert sign -ca-crt pqc-ca.crt -ca-key pqc-ca.key \
  -name "ru-msk-1" -ip "10.100.0.11/24" -groups "mesh" \
  -out-crt pqc-node.crt -out-key pqc-node.key
```

```yaml
handshakes:
  try_interval: 150ms
  retries: 20
  repair_delay: 15ms
  cached_packets: 256
```

### Проверка

```sh
nebula-cert print -path pqc-node.crt
sudo nebula -test -config examples/scenarios/10-pqc-fec-handshakes/pqc-node.yml
curl -s http://127.0.0.1:9100/metrics | grep handshake_ix1mlkem
```

### Важные нюансы

- **Все узлы в mesh-сети** должны использовать PQC CA (сертификаты Nebula v2) и совместимое семейство кривых; классические сертификаты v1 несовместимы с гибридными PQC-ключами.
- При высоких потерях пакетов увеличение `handshakes.cached_packets` (например, до `256`) не даёт первым прикладным пакетам теряться, пока завершается многопакетное KEM-рукопожатие.
