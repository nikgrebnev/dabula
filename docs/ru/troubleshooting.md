# Диагностика и устранение сбоев

В этом руководстве описаны встроенные точки диагностики Dabula, пошаговый разбор проблем со скоростью (особенно разница между однопоточным режимом и `-P 5` при BBR), а также частые ошибки развёртывания и точные способы их исправления.

---

## 1. Встроенная диагностика

### Веб-статус и карта сети (`status.listen`)

Включите `status.listen: 127.0.0.1:4280` (никогда не открывайте наружу):

- **`GET /status` и `GET /status.json`:** Текущее состояние `self`, `uplinks` (включая определённые за NAT эндпоинты), `peers` (`path`, `rttMs`, `lossPct`, `bulk`, `pinnedRelay`, `pinnedChainNext`), `lighthouses`, `detours`, `exitNat`, `egressProxy`, `proxyRouter` и `exitClient`.
- **`GET /map` и `GET /map.json`:** Интерактивный граф сети и матрица путей, построенные на основе `lighthouse.link_report_interval` и `map_push_interval`.
- **`POST /bulk-test`:** Запускает немедленный прогон `TestRequest` объёмом 32 КБ по активным пирам (пауза между запусками 30 с), чтобы сразу выявить обрезку потока со стороны DPI.

![Обзор /status в Dabula](../assets/status-overview.png)

![Матрица /map с результатами массовых проб 32 КБ](../assets/mesh-map-matrix-bulk.png)

### Проверка из CLI и инспекция живого демона

```sh
# Проверка синтаксиса, PKI, аплинков и ограничений loopback/overlay без запуска:
sudo nebula -test -config /etc/nebula/config.yml

# Инспекция работающего демона через локальный сокет управления (/var/run/nebula/ctl.sock):
sudo nebula ctl list-hostmap
sudo nebula ctl list-pending-hostmap
sudo nebula ctl print-tunnel -vpn-ip 10.100.0.12
sudo nebula ctl print-relays
sudo nebula ctl vpn-status -pretty
```

### Метрики Prometheus (`stats:`)

Включите `stats: { type: prometheus, listen: 127.0.0.1:9100, path: /metrics, message_metrics: true }`, чтобы отслеживать `exit_nat.*`, `egress_proxy.*`, `proxy_router.*`, `hostinfo.cached_packets.dropped` и `messages.{tx,rx}.handshake_ix1mlkem`.

---

## 2. Диагностика пропускной способности и асимметрии скорости

### Симптом: однопоточный `iperf3` даёт ~20–30 Мбит/с, а `iperf3 -P 5` достигает 100–150+ Мбит/с

Это одно из самых часто неверно диагностируемых явлений на трансграничных WAN-каналах (его ошибочно списывают на «шейпинг отдельного TCP-потока провайдером»).

#### Первопричина

Внутри одного шифрованного UDP-туннеля Nebula **все внутренние TCP-соединения используют один и тот же внешний UDP 5-tuple**. Провайдер или DPI физически не может отличить один внутренний TCP-поток от пяти потоков `-P 5` — поэтому шейпинг отдельных внутренних потоков на уровне внешнего UDP невозможен!

Настоящая причина — **фоновая потеря ~0.1% пакетов + задержка RTT при алгоритме TCP `CUBIC` по умолчанию в Linux** (формула пропускной способности Mathis / CUBIC):
- На трассе с RTT 30–60 мс **даже 0.1% потерь** заставляет CUBIC многократно резать `cwnd` при каждом потерянном пакете, ограничивая один TCP-поток уровнем ~20–30 Мбит/с.
- При `-P 5` пять независимых TCP-сессий держат по ~25–30 Мбит/с каждая, давая в сумме 125–150 Мбит/с.

#### Почему наивное расщепление пакетов по разным UDP-портам ломает TCP

Раскидывание пакетов одного туннеля round-robin по нескольким UDP-портам (`port_a`, `port_b`, `port_c`) ещё сильнее ухудшает скорость одного TCP-потока:
1. Разные очереди и маршруты порождают джиттер и **переупорядочивание пакетов (reordering)**; TCP воспринимает 3 пакета не по порядку как потерю и запускает ложный **Fast Retransmit**, обрушивая `cwnd`.
2. Растёт head-of-line blocking и нагрузка на **окно защиты от повтора (anti-replay window)**.
3. Реализация `listen.uplinks` в Dabula намеренно **привязывает каждого пира к одному выигравшему аплинку** через `path_probe` + `bulk_probe_gate` вместо расщепления пакетов по портам.

#### Пошаговое доказательство (`iperf3 -C bbr` и `iperf3 -u`)

Выполните три замера через туннель (`10.100.0.11` -> `10.100.0.12`):

```sh
# 1. Базовый один поток (обычно CUBIC): ~20-30 Мбит/с
iperf3 -c 10.100.0.12 -t 10

# 2. Многопоточный CUBIC: скачок до ~100-150+ Мбит/с (доказывает, что ёмкость канала есть)
iperf3 -c 10.100.0.12 -t 10 -P 5

# 3. Один поток с BBR + проверка UDP:
iperf3 -c 10.100.0.12 -t 10 -C bbr
iperf3 -c 10.100.0.12 -u -b 150M -t 10
```

Если `iperf3 -C bbr` поднимает скорость одного потока почти до уровня `-P 5` / UDP, единственной причиной была потеря ~0.1% при CUBIC.

#### Постоянное решение

Включите **`bbr` + `fq`** на обоих концах, увеличьте UDP-буферы ядра и Nebula и убедитесь в отсутствии фрагментации MTU:

```sh
sudo sysctl -w net.core.default_qdisc=fq
sudo sysctl -w net.ipv4.tcp_congestion_control=bbr
sudo sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216
```

В `config.yml`:

```yaml
listen:
  read_buffer: 4194304
  write_buffer: 4194304
tun:
  tx_queue: 5000
  mtu: 1380   # снизьте до 1280–1300 для PPPoE/LTE или при работе через релеи
```

---

## 3. Частые проблемы и точные решения

| Симптом / Ошибка | Первопричина | Точное решение |
| --- | --- | --- |
| Мелкие пинги проходят, SSH/HTTP зависают после ~16 КБ (`bulk=cut` в `/status`) | Stateful DPI/TSPU обрывает UDP 5-tuple после ~16 КБ трафика. | Уберите маяк с `:4242`, настройте `listen.uplinks` с 2–4 сокетами `port: 0` (`routines: 1`), включите `timers.bulk_probe_gate: true` и проверьте через `POST /bulk-test`. См. [Сценарий 2](scenarios.md#2-обход-обрывов-udp-потоков-dpi-после-16-кб-на-5-tuple). |
| Туннель остаётся на релее даже после восстановления прямого UDP | Обычное перерукопожатие отсутствует или блокируется; «залипание» релея. | Включите `timers.path_probe_interval: 20s` и `timers.relay_direct_retry_interval: 3m` (координированный `"PNCH"` без разрыва релея). Оставьте `rehandshake_interval` отключённым, если он не нужен специально. |
| Пиры за симметричным NAT никогда не поднимают прямой P2P | Hole punching включён только с одной стороны или не настроены релеи/цепочки. | Задайте `punchy.punch: true` и `punchy.respond: true`; настройте `relay.relays`, `relay.use_map: true` и симметричные `chain_peers` + `use_chains: true` для резервных маршрутов. |
| `listen.uplinks needs routines: 1, got N` | Пакетная отправка по отдельным сокетам мульти-аплинка требует однопоточного режима TUN. | Задайте на верхнем уровне `routines: 1` всегда, когда список `listen.uplinks` не пуст. |
| `listen.uplinks[0] "...": primary uplink must set a fixed port on a lighthouse` | На узле с `am_lighthouse: true` задано `uplinks[0].port: 0`. | Задайте явный ненулевой порт в `listen.uplinks[0].port` (например, `51821`) на маяках. |
| `vpn_panel.listen "..." must be loopback-only` | `vpn_panel.listen` задан на `0.0.0.0`, `::`, LAN или mesh IP. | Привязывайте строго к `127.0.0.1:4288`, `[::1]:4288` или `localhost:4288`. |
| `egress_proxy.listen` отклонён при запуске | Задан wildcard (`0.0.0.0`) или не-overlay IP. | Привязывайте строго к одному из собственных overlay VPN IP из сертификата узла (например, `10.100.0.21:4289`). |
| Многосекундные зависания на macOS, потери UDP, ложные переключения `exit_client` | LaunchDaemon работает под `ProcessType=Background` (`PRI 4T` на E-ядрах Apple Silicon). | Пропишите `<key>ProcessType</key><string>Interactive</string>` и `<key>Nice</key><integer>-10</integer>` в `/Library/LaunchDaemons/net.defined.nebula.plist`, выполните `bootout`/`bootstrap` и проверьте `ps -eo pid,ni,pri,comm \| grep '[n]ebula'`. |
| На macOS пропал интернет после `SIGKILL`/краша при включённом PF Killswitch | Остались `<state_dir>/pf.token` / `desired.json` / изменённый DNS. | Запустите Nebula штатно (при `always_on: false` восстановится автоматически) или сбросьте вручную при остановленном демоне: `sudo nebula -vpn-restore -config /etc/nebula/config.yml`. |
| Обновление из Control Plane откатилось через ~45 секунд | Dead Man's Switch в `sync_agent` откатил конфиг к `last_known_good.yml`, так как узел потерял связь с `control_plane_url` или упал при старте. | Проверьте `nebula -config ... -test`, сверьте `sync_agent.control_plane_url` с адресом админ/mesh-слушателя и разрешение TCP `4299` в `firewall.inbound`, изучите логи вокруг `pending_rollback.json`. |
| Сертификат Sub-CA / телефона отклонён (`certificate signature` или несоответствие `ca`) | На пирах/маяках в `pki.ca` указан только `ca.crt` без сертификата Sub-CA или нарушены ограничения Sub-CA (`-networks`, `-groups`, `-unsafe-networks`). | Объедините корневой CA и Sub-CA в `pki.ca` (`cat ca.crt subca.crt > ca-bundle.crt`) на всех проверяющих узлах и проверьте сертификаты через `nebula-cert verify -ca ca-bundle.crt -crt node.crt` и `nebula-cert print -path subca.crt`. |
