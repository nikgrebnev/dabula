# Exit NAT, изолированные выходы, VPN-панель и Phone VPN

Dabula встраивает прямо в Nebula полноценный стек выходного шлюза и клиентского VPN без настройки ОС хоста: серверный userspace NAT (`exit_nat`), клиентское переключение выходов по схеме Active-Standby (`exit_client`), изоляцию выходных клиентов (`isolated_exit_cidrs`), локальную веб/CLI-панель управления (`vpn_panel`) и выдачу мобильных профилей по QR (`phone_vpn` + `dabula-android`).

---

## 1. Userspace Exit NAT (`exit_nat:`)

> **Предупреждение о пропускной способности и области применения — не для 10G / магистрального транзита ЦОД**
>
> `exit_nat` — это встроенный userspace L3/L4 NAT-прокси на базе gVisor netstack. Он создан для **персонального и выборочного VPN-выхода** (обычно десятки или несколько сотен Мбит/с на ядро CPU), где важнее всего **нулевая конфигурация ОС хоста** — например, запуск выходного узла в distroless или непривилегированном контейнере без включения `net.ipv4.ip_forward`, правил `iptables`/`nftables` `MASQUERADE` или настройки `TCPMSS`-клэмпинга.
>
> Он **НЕ предназначен для 10G или высоконагруженного L3-транзита уровня ЦОД**. Для многогигабитной / 10G маршрутизации оставьте `exit_nat.enabled: false` и используйте ядерный L3-форвардинг (`net.ipv4.ip_forward=1`) с `iptables`/`nftables` `MASQUERADE` (или маршрутизируемыми подсетями без NAT) и ядерным `TCPMSS`-клэмпингом.

### Как работает `exit_nat`

При `exit_nat.enabled: true` входящие overlay-пакеты, прошедшие файрвол Nebula и адресованные не на собственный overlay IP этого узла, не на широковещательный и не на мультикаст-адрес, направляются во встроенный gVisor netstack вместо TUN-устройства хоста:

1. **TCP:** соединения терминируются в userspace внутри gVisor. Nebula устанавливает соединение к точке назначения из сетевого стека хоста *до* завершения TCP-рукопожатия, поэтому недоступные или отклоняющие порты сразу возвращают пиру честный TCP `RST`, не подвешивая уже принятый сокет.
2. **UDP:** для потоков создаются сессии по 4-tuple, проксируемые через подключённые UDP-сокеты хоста и автоматически закрываемые по таймауту `udp_idle_timeout`.
3. **ICMPv4 Echo (`ping`):** перехватывается при `icmp_enabled: true`, проверяется через хостовые ICMP-сокеты (сначала непривилегированный `udp4`-ping сокет, затем фолбэк на raw `ip4:icmp`) и отвечает синтезированным IPv4 + ICMPv4 Echo Reply.

Все исходящие сокеты открываются из обычного сетевого namespace хоста выходного узла, поэтому ответный трафик маршрутизируется обратно естественным образом без единого правила `MASQUERADE` или `ip_forward`.

### Предварительные требования

1. **Подсеть в сертификате (`unsafe_networks`):** подпишите сертификат выходного узла с `-subnets 0.0.0.0/0` (и/или `::/0`, либо конкретными выходными префиксами).
2. **Входящее правило файрвола (`local_cidr`):** поскольку `default_local_cidr_any` по умолчанию равен `false`, добавьте явные правила `firewall.inbound` с `local_cidr: 0.0.0.0/0` (и/или `::/0`):
   ```yaml
   firewall:
     inbound:
       - port: any
         proto: any
         group: exit-clients
         local_cidr: 0.0.0.0/0
   ```
3. **Маршрутизация на клиенте:** настройте `exit_client` или `tun.unsafe_routes` на клиентских узлах.

### Справочник конфигурации (`exit_nat:`)

```yaml
exit_nat:
  enabled: true                 # Только при старте; по умолчанию false
  mtu: 0                        # Горячая перезагрузка; 0 = авто из MTU маршрута пира / tun.mtu (минимум >= 576 IPv4 / >= 1280 IPv6)
  mark: 0                       # Горячая перезагрузка; Linux SO_MARK (число или 0x hex; предупреждение + no-op вне Linux)
  allow_cidrs: []               # Горячая перезагрузка; пусто = обслуживать все нелокальные назначения
  #deny_cidrs: []               # Горячая перезагрузка; если не задан, по умолчанию блокирует RFC1918/CGNAT/link-local/ULA
  max_tcp_conns: 4096           # Горячая перезагрузка
  max_udp_sessions: 4096        # Горячая перезагрузка
  tcp_dial_timeout: 10s         # Горячая перезагрузка
  tcp_idle_timeout: 5m          # Горячая перезагрузка
  udp_idle_timeout: 2m          # Горячая перезагрузка
  icmp_enabled: true            # Горячая перезагрузка
```

### Безопасность, владение трафиком и объявление выхода по умолчанию

- **Владение трафиком и отсутствие провала на TUN при запрете:** когда `allow_cidrs` пуст, `exit_nat` забирает все нелокальные адреса назначения. Когда `allow_cidrs` задан, через `exit_nat` идут только совпавшие адреса, а остальные `unsafe_routes` передаются в TUN-устройство хоста. Если `exit_nat` владеет адресом и отбрасывает его из-за `deny_cidrs` или безусловно запрещённого диапазона, пакет дропается (`exit_nat.dropped.denied`) и **никогда** не проваливается в TUN хоста.
- **Защита от SSRF и доступа к LAN:** если `deny_cidrs` не указан, по умолчанию блокируются `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `fc00::/7` и `fe80::/10`. Задайте `deny_cidrs: []` явно, чтобы разрешить цели в RFC1918 LAN за выходным узлом. Loopback (`127.0.0.0/8`, `::1/128`), unspecified (`0.0.0.0/8`, `::/128`), мультикаст (`224.0.0.0/4`, `ff00::/8`) и собственные overlay-сети этого узла **запрещены всегда безусловно**.
- **Защита от случайного объявления интернет-выхода (`linkFlagExitNat` / `AdvertisesDefaultExit`):** узел с `exit_nat` объявляет флаг `linkFlagExitNat` в отчётах линков маяку (становясь видимым как интернет-выход в `exit_client` / `vpn_panel`) **только** при выполнении обоих условий:
  1. Его сертификат содержит префикс по умолчанию `/0` в `UnsafeNetworks` (`0.0.0.0/0` или `::/0`).
  2. `exit_nat.allow_cidrs` пуст или явно включает префикс `/0`.

#### Пример выходного шлюза только для локальной сети (LAN-Only)

Чтобы открыть доступ к `192.168.15.0/24` за узлом с `exit_nat`, не объявляя его общим интернет-выходом:
1. Подпишите сертификат шлюза с `-subnets "192.168.15.0/24"` (без `0.0.0.0/0`).
2. Задайте `exit_nat.allow_cidrs: ["192.168.15.0/24"]`, `exit_nat.deny_cidrs: []` и правило `firewall.inbound` с `local_cidr: 192.168.15.0/24`.
3. На клиентах направьте префикс через `exit_client.split_routes` (`via: 10.100.0.30`). Поскольку `AdvertisesDefaultExit` равен `false`, `exit_client` не включит этот узел в автовыбор интернет-выхода.

### MTU, двунаправленный TCP MSS-клэмпинг и лимиты

Для каждого пакета `exit_nat` определяет `peerMTU` из overlay `MTUProvider` пира (`tun.routes` / `tun.mtu`), ограничивая сверху `exit_nat.mtu` (если `> 0`) и снизу значениями `>= 576` (IPv4) / `>= 1280` (IPv6):
- **Двунаправленный TCP MSS-клэмпинг:** ограничивает TCP MSS до `min(existingMSS, peerMTU - ipHdrLen - 20)` на **обоих** направлениях — на входящем `SYN` и исходящем `SYN-ACK`, с пересчётом контрольной суммы TCP в обе стороны.
- **Фрагментация IPv4 и ICMP Frag Needed:** исходящие не-TCP IPv4-пакеты больше `peerMTU` с флагом `DF=0` фрагментируются на части `<= peerMTU`. Пакеты с `DF=1` (или слишком большие пакеты IPv6) отбрасываются с увеличением счётчика `exit_nat.dropped.mtu`, а для IPv4 клиенту возвращается синтезированный ICMPv4 Type 3 Code 4 (`nextHopMTU = peerMTU`).
- **Поддерживаемые протоколы:** TCP (IPv4 и IPv6), UDP (IPv4 и IPv6), ICMPv4 Echo (`ping`). Не поддерживаются: SCTP, GRE, ESP, ICMPv6 Echo, raw broadcast/multicast.
- **Права на ICMP:** непривилегированные `udp4` ping-сокеты требуют включения GID процесса Nebula в Linux `net.ipv4.ping_group_range`; иначе для raw `ip4:icmp` требуется `CAP_NET_RAW`. Отказ прав мягко отключает ICMP, не затрагивая TCP/UDP.
- **Ограничения ресурсов:** активные TCP-соединения ограничены `max_tcp_conns` (лишние `SYN` получают `RST` и считаются в `exit_nat.tcp.rejected`), активные UDP-сессии — `max_udp_sessions` (`exit_nat.udp.rejected`), а одновременные ICMP-пробы — лимитом в `64`.
- **Метрики:**
  - `go-metrics`: `exit_nat.rx.packets`, `exit_nat.tx.packets`, `exit_nat.rx.bytes`, `exit_nat.tx.bytes`, `exit_nat.dropped.denied`, `exit_nat.dropped.mtu`, `exit_nat.tcp.active`, `exit_nat.tcp.rejected`, `exit_nat.tcp.dial_errors`, `exit_nat.udp.active`, `exit_nat.udp.rejected`.
  - Поклиентский коллектор Prometheus: `nebula_host_exit_nat_client_rx_bytes_total`, `nebula_host_exit_nat_client_tx_bytes_total`, `nebula_host_exit_nat_client_rx_packets_total`, `nebula_host_exit_nat_client_tx_packets_total`, `nebula_host_exit_nat_client_tcp_active`, `nebula_host_exit_nat_client_udp_active`, `nebula_host_exit_nat_client_info` (метки `client_ip`, `client_kind` = `node`/`phone` и `client_name`).
  - `/status.json`: при включении содержит объект `exitNat`.

---

## 2. Клиентская маршрутизация Active-Standby (`exit_client:`)

`exit_client` работает строго по схеме **одного активного выхода (Active-Standby)** и никогда не делает ECMP между несколькими выходными узлами (NAT-соединения клиента ломаются, если пакеты одного потока уходят через разные внешние IP). Все ключи поддерживают горячую перезагрузку:

```yaml
exit_client:
  # default_enabled: true       # Взаимоисключающе с default_action
  default_action: exit          # exit | direct | drop (взаимоисключающе с default_enabled)
  direct_mode: userspace        # userspace | os (только при старте для обвязки DirectForwarder)
  exits:
    - 10.100.0.1
    - 10.100.0.2
  exit_groups:
    eu-exits:
      - 10.100.0.1
      - 10.100.0.2
  pin_manual_exit: false        # Если true, ручной выбор выхода сохраняется даже при кратковременных сбоях
  auto_failover: true           # По умолчанию true
  auto_failback: false          # По умолчанию false (липкий standby предотвращает переключения туда-сюда)
  failover_interval: 3s         # По умолчанию 3s
  failover_threshold: 3         # Подряд идущих тиков отказа/восстановления; по умолчанию 3
  standby_warmup_interval: 20s  # Прогрев резервных туннелей (0 отключает); по умолчанию 20s
  standby_warmup_count: 2       # Число приоритетных резервных выходов для прогрева (по умолчанию 2, макс. 3)
  split_routes:
    - cidr: 192.168.0.0/16
      direct: true
      comment: "keep local LAN direct"
    - cidr: 203.0.113.0/24
      via: 10.100.0.2
      comment: "pin prefix to secondary exit"
  route_sets:
    - name: geo-ru
      type: mmdb                # cidr | mmdb
      asset: country-mmdb       # Ассет Control Plane (либо path: /etc/nebula/Country.mmdb)
      countries: ["RU"]
      action: direct            # via | direct | drop
      optional: false
    - name: blocked-ips
      type: cidr
      path: /etc/nebula/blocked.lst
      action: via               # Привязка к via[] или exit_group
      exit_group: eu-exits
      watch_interval: 1m
      bounds:
        min_prefixes: 10
        max_prefixes: 500000
        min_v4_bits: 8
        min_v6_bits: 16
```

### Фейловер, гистерезис, прогрев, 7-слойный порядок маршрутизации и `route_sets`

- **Выбор при фейловере:** после `failover_threshold` подряд нездоровых тиков (при `auto_failover: true`) переключается на здорового кандидата с наименьшим измеренным RTT (при равенстве или отсутствии замеров RTT — в порядке списка `exits`).
- **Авто-возврат (auto-failback) и гистерезис:** при `auto_failback: true` в автоматическом режиме через `failover_threshold` здоровых тиков происходит возврат, если более приоритетный выход имеет не худший RTT либо любой здоровый измеренный выход выигрывает у активного с учётом гистерезиса:
  $$\text{candRTT} + \max(10\,\text{ms},\; \text{activeRTT} / 5) < \text{activeRTT}$$
  Явный ручной выбор (`SelectActiveExit` / `pin_manual_exit`) остаётся активным, пока здоров, и возвращается на прежний выход после его восстановления.
- **Прогрев standby-туннелей и мгновенное пробуждение:** периодически зондирует до `standby_warmup_count` (по умолчанию `2`, макс. `3`) резервных выходов каждые `standby_warmup_interval` (по умолчанию `20s`) лёгкими 0-байтовыми пакетами `TestRequest`, чтобы исключить задержку рукопожатия при переключении. Кроме того, `connection_manager` мгновенно будит монитор через `NotifyPeerDegraded`, если активный выход переходит в `pendingDeletion` или фиксирует результат `bulk=cut`/`fail`.
- **7-слойный приоритет маршрутизации пакетов:** исходящие пакеты в `inside.go` / `exit_client` проверяются строго по порядку:
  1. **Собственные / mesh VPN-сети** (локальный хост или прямой пир Nebula).
  2. **Переопределения портов проб** (per-source-port active/standby path probes).
  3. **Статические `split_routes` + закреплённые DNS IP** (longest-prefix match; `via: <exit-ip>` или `direct: true`).
  4. **Динамические split-маршруты `mesh_dns`** (ограниченные по TTL записи `/32` и `/128` по LPM).
  5. **`route_sets` (в порядке объявления):** сопоставляет крупные списки CIDR (`type: cidr`) или GeoIP MMDB (`type: mmdb` с `countries`) из локального `path:` (автоперезагрузка по `watch_interval`) или ассета Control Plane (`asset:`). Действия: `via` (`via:` или `exit_group`), `direct` или `drop`. `bounds` (`min_prefixes`, `max_prefixes`, `min_v4_bits`, `min_v6_bits`) отклоняет битые или усечённые перезагрузки, сохраняя прошлую рабочую таблицу.
  6. **Специфичные `tun.unsafe_routes`** (`SpecificRoutesFor` с длиной префикса `> 0`).
  7. **Правила по UID приложений (mobile) и `default_action`:** `exit` (через активный выход), `direct` (userspace `DirectForwarder` при `direct_mode: userspace`) или `drop`.
- **Семантика fail-closed при `pending_sync`:** если хотя бы один обязательный (`optional: false`) набор `via`/`drop` ещё не загружен или не синхронизирован, `exit_client` переходит в `pending_sync: true` (`direct_suppressed: true`, список в `blocking_route_sets`), подавляя нижестоящие правила `direct` в 5-м слое и `default_action: direct` в 7-м слое (трафик отбрасывается до готовности таблиц).

---

## 3. Изолированные выходы (`isolated_exit_cidrs`) и изоляция через Sub-CA

Когда недоверенные/персональные клиенты (или выданные телефоны) делят общую overlay-сеть с инфраструктурой, их можно изолировать от peer-to-peer доступа и сервисов хоста:

1. **Политика изоляции пиров (`isolated_exit_cidrs` и `isolated_exit_allowed_targets`):**
   - Настраивается на верхнем уровне конфига (поддерживает горячую перезагрузку; lock-free префиксная таблица `bart.Lite`):
     ```yaml
     isolated_exit_cidrs:
       - "10.100.200.0/24"       # Недоверенные exit-only клиенты / телефонный пул
     isolated_exit_allowed_targets:
       - "10.100.0.1"            # Опциональные явные цели (маяки и живые exit_nat-узлы разрешены автоматически)
     ```
   - Пиры из `isolated_exit_cidrs` могут обнаруживать, запрашивать, устанавливать рукопожатия и ретранслировать трафик **только** к маякам, живым узлам `exit_nat` (`linkFlagExitNat`) и явно перечисленным `isolated_exit_allowed_targets`. Один изолированный клиент **никогда** не достучится до другого изолированного клиента или внутренних серверов mesh-сети.
2. **Модификатор файрвола только для выхода (`firewall.inbound[].exit_nat_only: true`):**
   - Допустим только в правилах `firewall.inbound` (небулево значение или использование в `outbound` отклоняется при разборе/перезагрузке конфига).
   - При `exit_nat_only: true` правило срабатывает **только** тогда, когда `exit_nat` включён и пакет направлен на внешнее назначение через `exit_nat` — никогда на собственный overlay IP выходного узла, broadcast, limited broadcast или multicast (так порты SSH/API на самом выходном узле остаются закрытыми для exit-only клиентов).
3. **Двухуровневый подчинённый CA (`pki.issuer_cert` и `nebula-cert sign-subca`):**
   - Позволяет держать ключ корневого CA полностью офлайн и ограничивает полномочия Sub-CA (`-networks`, `-unsafe-networks`, `-groups`, `-duration`):
     ```sh
     nebula-cert sign-subca \
       -ca-crt ca.crt -ca-key ca.key \
       -name "phone-subca" \
       -networks "10.100.200.0/24" \
       -groups "phones,isolated-exit" \
       -out-crt subca.crt -out-key subca.key
     ```
   - Листовые узлы, подписанные Sub-CA, предъявляют промежуточный сертификат через `pki.issuer_cert: /etc/nebula/subca.crt` (поддерживает горячую перезагрузку и inline PEM), который передаётся в рукопожатии вместе с листовым сертификатом для проверки полной цепочки по `pki.ca`.

---

## 4. Локальная веб-панель управления (`vpn_panel:`)

`vpn_panel` предоставляет подключаемый автономный локальный веб-интерфейс (`GET /`) и JSON API для управления `exit_client`, split-маршрутизацией, телеметрии каналов, нагрузочного тестирования, выдачи телефонных профилей, а также системной маршрутизации macOS / PF Killswitch / переключения DNS. По умолчанию выключена (`vpn_panel.enabled: false`).

Все встроенные веб-интерфейсы (`Control Plane`, `vpn_panel`, `/map`, `/status`) содержат в шапке встроенный переключатель языка **EN / RU** (`?lang=ru|en`, выбор сохраняется в `localStorage`).

![Локальная VPN-панель](../assets/vpn-panel-main-ru.png)

### Модель безопасности

1. **Привязка строго к loopback:** `vpn_panel.listen` (по умолчанию `127.0.0.1:4288`) обязан разрешаться исключительно в loopback (`127.0.0.0/8`, `::1` или `localhost`, ведущий только в loopback). Wildcard (`0.0.0.0`, `::`, `:4288`) и не-loopback адреса отклоняются при старте и в `nebula -test`.
2. **Защита от DNS-rebinding:** каждый HTTP-запрос должен нести loopback-заголовок `Host`, совпадающий с портом слушателя (иначе `403`).
3. **Защита от CSRF и межсайтовых запросов:** при старте процесса генерируется 32-байтовый hex-токен через `crypto/rand`, встраиваемый в `GET /` (`<meta name="nebula-token">`). Каждый `POST` обязан содержать совпадающий `X-Nebula-Token` (сравнение за постоянное время) и совпадающий хост `Origin`, если заголовок присутствует.
4. **Автономная работа в офлайне:** выставляются заголовки `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` и `Cache-Control: no-store`. Ноль внешних CDN-зависимостей — интерфейс полностью работоспособен даже при активном fail-closed Killswitch.

### Элементы управления Web UI и аудит-логи

- **Явный fail-closed Killswitch отдельно от VPN OFF:** выключение VPN из верхней панели (`#vpnToggleBtn`) отправляет только `{"defaultEnabled": false}` и **никогда** не отключает Killswitch (`#ksToggleBtn`) молча; PF остаётся в режиме fail-closed до явного отключения через `#ksToggleBtn`, карточку 2 или `nebula ctl vpn-off`.
- **Аудит-логи:** каждая мутация состояния (`apply_update`, `disable_vpn`, `select_exit`, `set_split_routes`, `upsert_split_route`, `delete_split_route`) пишет структурированный `Info`-лог с полями `defaultEnabled`, `killswitch`, `alwaysOn`, `blockIPv6`, `manageDNS`, `activeExit` и `splitCount`.

### HTTP JSON API (`vpn_panel.listen`)

Все `POST`-эндпоинты требуют `X-Nebula-Token` и совпадающие loopback-заголовки `Host` / `Origin`:

| Эндпоинт | Метод | Назначение |
| --- | --- | --- |
| `/` | `GET` | Автономный HTML/JS интерфейс панели управления со встроенным CSRF-токеном. |
| `/api/state` | `GET` | Живой снимок `vpnPanelState` (`exit_client`, включая `default_action`, `route_sets`, `pending_sync`, `direct_suppressed`, `blocking_route_sets`, статус ОС, флаги защиты, split-маршруты, аплинки, маяки, прямые/релейные пиры, bypass-маршруты, сводка по телефонам). |
| `/api/vpn` | `POST` | Атомарно обновляет `defaultEnabled`/`defaultAction`, `exits`, `activeExit`, `autoFailover`, `autoFailback`, `alwaysOn`, `killswitch`, `blockIPv6`, `manageDNS`, `dnsServers`, `bypassCIDRs` с откатом при ошибке ОС. |
| `/api/exit/select` | `POST` | Переключает активный выход (`{"exit": "<vpn_ip>"}`) в userspace, не затрагивая маршруты хоста, PF или DNS. |
| `/api/exit/explain` | `GET`, `HEAD` | Объясняет решение 7-слойной маршрутизации для `?ip=<addr>` без DNS-запросов (`layer`, `decision`, `target`, `rule`, `pending_sync`, `skipped_layers`). |
| `/api/split` | `POST` | Заменяет `splitRoutes` (`{"splitRoutes": [{"cidr", "via", "direct", "comment"}]}`), синхронизируя `exit_client`, маршруты ОС и `desired.json`. |
| `/api/external-ip` | `POST` | Проверяет внешний IP выхода и задержку (таймаут 4s) -> `{"ip", "endpoint", "elapsedMs", "error"}`. |
| `/api/load-test` | `POST` | Запускает тест пропускной способности/задержки выхода (если настроен). |
| `/api/phones` | `GET` | Возвращает список управляемых телефонных записей, пул CIDR, `canIssue` и `revokeAllBefore`. |
| `/api/phones/issue` | `POST` | Выпускает новый сертификат телефона и QR-payload `dabula1:`/`dabula://` (`{"name", "ttlHours"}`). |
| `/api/phones/reissue` | `POST` | Перевыпускает учётные данные для существующего телефона. |
| `/api/phones/rename` | `POST` | Переименовывает телефонную запись. |
| `/api/phones/revoke` | `POST` | Отзывает сертификат / запись телефона. |
| `/api/phones/sync` | `POST` | Запускает немедленную синхронизацию реестра телефонов между пирами. |
| `/api/desktop/import/inspect` | `POST` | Разбирает и показывает предпросмотр payload `dabula1:` или `dabula://import?p=...` перед сохранением. |
| `/api/desktop/import/save` | `POST` | Валидирует и записывает импортированный десктопный конфиг с правами `0600`. |

### Конфигурация (`vpn_panel:`)

```yaml
vpn_panel:
  enabled: true                          # Только при старте; по умолчанию false
  always_on: false                       # Горячая перезагрузка; Killswitch без утечек между рестартами
  listen: 127.0.0.1:4288                 # Только при старте; принудительно только loopback
  state_dir: /var/run/nebula-vpn-panel   # Только при старте; права 0700
  dns:                                   # Горячая перезагрузка
    - 1.1.1.1
    - 8.8.8.8
  bypass_cidrs:                          # Горячая перезагрузка
    - 192.168.0.0/24
    - 172.20.0.0/16
```

### macOS PF Killswitch, аварийное восстановление, Always-On и LaunchDaemon

На macOS (`darwin`) изменение системных маршрутов (`route`), загрузка правил PF (`pfctl`) и переключение DNS (`networksetup`) требуют прав **root** (`sudo` или `LaunchDaemon`). На Linux и других ОС подсистема OS PF/DNS сообщает `supported: false`, при этом `exit_client` Active-Standby, split-маршрутизация, телеметрия и проверка внешнего IP продолжают работать.

- **Аварийное восстановление (`pf.token` и `os_state.json`):** хранится в `vpn_panel.state_dir` (по умолчанию `/var/run/nebula-vpn-panel`, права `0700`). Штатное завершение вызывает `Restore()`, если не активны одновременно Always-On и Killswitch. После аварийного завершения (`SIGKILL`/сбой) при выключенном Always-On стартовый `Recover()` восстанавливает `/etc/pf.conf`, освобождает `pfctl -X` и возвращает сохранённые DNS/маршруты.
- **Перезапуск Always-On без утечек и `-vpn-restore`:** при `always_on: true` изменения атомарно (`0600`) сохраняются в `<state_dir>/desired.json`. Остановка при включённом Killswitch пропускает `Restore()`, оставляя PF в fail-closed состоянии на время рестарта. При запуске Nebula подхватывает `<state_dir>/pf.token` на месте через `pfctl -f <pf.conf>` без сброса состояний и утечки пакетов. Аварийный сброс при остановленном демоне:
  ```sh
  sudo nebula -vpn-restore -config /etc/nebula/config.yml
  ```
- **Автоперепривязка при смене сети, таблицы PF и закрепление DNS:** получает сглаженные (`1s`) события `OnNetworkChange()` плюс опрашивает **физический шлюз каждые 2 секунды** (`pollPhysicalGateway`). Если `route -n get default` временно не видит шлюза, PF и туннельные маршруты остаются активными (fail-closed) до возвращения шлюза. Активные `0.0.0.0/1`, `128.0.0.0/1` и неизменившиеся split-маршруты остаются на месте без перемаршрутизации, а более узкие `via:` split-маршруты перекрывают широкие `bypass_cidrs` по longest-prefix match. При активных `route_sets` или `default_action: direct` под PF killswitch заполняются постоянные таблицы `<via_static_nets>` (3-й слой `via` + закреплённые DNS), `<direct_dynamic>` (4-й слой прямых `mesh_dns`), `<direct_nets>` (5-й слой `direct` за вычетом пересечений с `via`/`drop`) и `<via_nets>` (5-й слой `via`/`drop`), при этом финальное правило `block drop out quick all` остаётся включённым, если `default_action != "direct"` или активно `pending_sync`. При `default_action: direct` и `manageDNS` IP-адреса DNS-серверов закрепляются через `SetPinnedViaIPs` в 3-м слое и `<via_static_nets>` во избежание утечек DNS.
- **Предупреждение о приоритете macOS LaunchDaemon:** устанавливайте `/Library/LaunchDaemons/net.defined.nebula.plist` с `<key>ProcessType</key><string>Interactive</string>` и `<key>Nice</key><integer>-10</integer>` (как в `examples/service_scripts/nebula.plist` и `nebula.service`).
  > **Внимание:** никогда не задавайте `ProcessType=Background` на macOS (особенно на Apple Silicon) — Background QoS (`PRI 4T`) прибивает Nebula к энергоэффективным ядрам, вызывая многосекундные задержки планировщика, потери UDP, таймауты `path_probe`/`bulk_probe` и ложные переключения `exit_client`.
  Проверяйте командой: `ps -eo pid,ni,pri,comm | grep '[n]ebula'` (ожидается `NI -10` и `PRI` отличный от `4`).

### Управление через CLI (`nebula ctl vpn-*`)

Все VPN-действия работают через `/var/run/nebula/ctl.sock` (с поддержкой `-json` / `-pretty`). Если `vpn_panel.enabled: false`, команды `nebula ctl vpn-*` работают напрямую с userspace `exit_client` (без macOS PF/DNS и `desired.json`):

```sh
nebula ctl vpn-status -pretty
nebula ctl vpn-on -exits 10.100.0.1,10.100.0.2 -exit 10.100.0.1 -default-action exit -killswitch -always-on -dns -dns-servers 1.1.1.1,8.8.8.8
nebula ctl vpn-exit 10.100.0.2
nebula ctl vpn-split-add -cidr 192.168.15.0/24 -via 10.100.0.30 -comment "Office LAN"
nebula ctl vpn-split-del 192.168.15.0/24
nebula ctl vpn-off -clear-split
nebula ctl vpn-external-ip -json
```

---

## 5. Реестр телефонов (`phone_vpn:`) и Android (`dabula-android`)

`phone_vpn:` позволяет управлять и выпускать изолированные мобильные профили (QR `dabula1:...` / deep-link `dabula://import?p=...`) прямо с админского узла или из `vpn_panel`.

![Выдача телефонных QR и десктопный импорт](../assets/vpn-panel-phones-import.png)

### Справочник конфигурации (`phone_vpn:`)

```yaml
phone_vpn:
  enabled: true                          # Только при старте; по умолчанию false
  state_file: /var/lib/dabula/phones.json # Только при старте; файл реестра телефонов
  pool_cidr: 10.100.200.0/24             # Горячая перезагрузка; IPv4 <= /30 или IPv6 <= /126 (не /0)
  default_ttl: 8760h                     # Горячая перезагрузка; по умолчанию 8760h (365d)
  admin_groups: ["admins"]               # Горячая перезагрузка; пиры, которым разрешён запрос/синхронизация реестра
  exits: ["10.100.0.1", "10.100.0.2"]    # Горячая перезагрузка; VPN IP выходов, зашиваемые в QR-бандлы
  issuer_cert: /etc/nebula/phone-subca.crt # Опциональный Sub-CA сертификат для телефонов
  issuer_key: /etc/nebula/phone-subca.key  # Опциональный ключ Sub-CA
  root_ca_cert: /etc/nebula/ca.crt         # Корневой CA, встраиваемый в мобильные бандлы
  peer_ca_cert: /etc/nebula/ca.crt         # Опциональный якорь доверия для пиров
```

Все операции управления телефонами (список, выпуск с опциональным TTL, перевыпуск, переименование, отзыв и синхронизация между пирами) доступны в `vpn_panel` по маршрутам `/api/phones*`.

### Клиент-компаньон для Android (`dabula-android`)

- **Репозиторий:** [nikgrebnev/dabula-android](https://github.com/nikgrebnev/dabula-android)
- **Ядро библиотеки (`mobile/` -> `dabula.aar`):** собирается через `mobile/build-aar.sh` (`-trimpath -ldflags="-s -w"`, по умолчанию `--target android/arm64 --api 26 --javapkg org.dabula.vpn.core`).
- **Мультиплексирование нескольких сетей (`MultiNode`) и userspace direct:** обслуживает до **8 одновременных сетей Nebula** (`maxMuxNetworks = 8`) поверх одного дескриптора Android `VpnService` TUN (`defaultMuxTunIP = 100.64.250.2`) с userspace NAT на gVisor, общим userspace `DirectForwarder` (`direct_mode: userspace` автоматически прописывается в `phone_profile`), защитой сокетов (`PlatformCallback`) и живой интеграцией `ControlPlaneSync` (`ConfigureControlPlaneSync`, `TriggerSyncNow`, `SetSyncAutoApply`, `ApprovePendingSync`, `GetSyncStatusJSON`).
- **Наборы маршрутов, локальные переопределения и офлайн-кэш (`RouteSetBlobStore`):** использует общий контентно-адресуемый `RouteSetBlobStore` между сетями `MultiNode`, синхронно проверяет офлайн-пины владельцев до `ctrl.Start()` и экспортирует gomobile-методы (`SeedSyncedRouteSets`, `SetLocalRouteSetOverrides`, `GetRouteSetStatusJSON`, `RemoveRouteSetOwner`, `PruneRouteSetOwners`) для чистого слияния синхронизированной политики с локальными переопределениями и отображением `pending_sync`.
- **Маршрутизация по UID приложений:** `SetAppRoutes` / `SetDefaultNetwork` / `SelectExit` / `SetExitPool` привязывают конкретные Android-приложения (по UID) к определённой сети Nebula и пулу выходов.
- **Встроенный мобильный MeshDNS (`100.64.250.53:53`):** перехватывает DNS-трафик на `100.64.250.53:53` внутри мобильного TUN, локально отвечает на записи `*.mesh` (`UpdateMeshHosts`, `SetDomainRoutes`, `UpdateExitGroups`) и вставляет ограниченные по TTL split-маршруты в активный `exit_client`.
