# Справочник CLI и HTTP / Metrics API

Полный справочник по флагам `nebula`, подкомандам `nebula ctl`, `nebula-cert`, `nebula-service`, встроенным HTTP-эндпоинтам и метрикам Prometheus.

---

## 1. Флаги демона и утилит `nebula`

```text
nebula [flags]
nebula ctl <subcommand> [args...]
```

| Флаг | По умолчанию | Описание |
| --- | --- | --- |
| `-config <path>` | По умолчанию ОС | Путь к YAML-файлу конфигурации или каталогу с конфигами. |
| `-test` | `false` | Проверить конфигурацию и выйти (`0` = валидна, не 0 = ошибка). |
| `-version` | `false` | Вывести версию сборки и выйти. |
| `-help` | `false` | Вывести справку по флагам CLI и выйти. |
| `-keygen` | `false` | Сгенерировать пару ключей Nebula локально (без `nebula-cert`) и выйти. |
| `-out-key <path>` | `""` | Путь для сохранения закрытого ключа (обязателен с `-keygen`). |
| `-out-pub <path>` | `""` | Путь для сохранения открытого ключа (с `-keygen`). |
| `-curve <name>` | `25519` | Кривая для `-keygen` (`25519`, `P256` или поддерживаемые PQ/гибридные кривые). |
| `-enroll-apply <file\|->` | `""` | Атомарно применить JSON-файл `EnrollResponse` (или `-` из stdin) в `-config-dir`, провалидировать конфиг и выйти. |
| `-config-dir <dir>` | `/etc/nebula` | Целевой каталог конфигов для `-enroll-apply` (алиас `-out-dir`, алиас ввода `-in` при `-enroll-apply=true`). |
| `-vpn-restore` | `false` | Сбросить macOS PF Killswitch, вернуть сохранённые маршруты/DNS, очистить `desired.json` и выйти. |

При обычном старте (без `-test`) `nebula` до загрузки конфига запускает `recoverPendingRollbackIfBootFails`, поэтому падение во время структурного обновления `sync_agent` автоматически откатывается к `last_known_good.yml`.

---

## 2. Подкоманды `nebula ctl`

Взаимодействует с работающим демоном через `local_api.control.socket` (по умолчанию `/var/run/nebula/ctl.sock`, либо named pipe на Windows). Большинство команд поддерживают `-json` и `-pretty` (определены в `commands/names.go`).

### Основные и диагностические команды

| Подкоманда | Описание |
| --- | --- |
| `help` | Вывести список зарегистрированных команд управления. |
| `version` | Вывести версию работающего демона. |
| `identity` | Вывести идентификацию и данные сертификата этого узла. |
| `device-info` | Вывести сведения об устройстве TUN и сети. |
| `reload` | Запустить горячую перезагрузку конфигурации (аналог `SIGHUP`). |
| `log-level` / `log-format` | Просмотреть или динамически изменить уровень / формат логирования. |
| `list-hostmap` | Список установленных активных туннелей пиров в `HostMap`. |
| `list-pending-hostmap` | Список незавершённых рукопожатий. |
| `list-lighthouse-addrmap` | Список таблиц адресов маяка. |
| `query-lighthouse` | Запросить у маяка адреса для VPN IP пира. |
| `print-cert` | Вывести поля сертификата для туннеля пира. |
| `print-tunnel` | Вывести детальное состояние туннеля для VPN IP пира. |
| `print-relays` | Вывести активные релейные привязки и пиров, идущих через этот узел. |
| `create-tunnel` | Принудительно инициировать туннель к VPN IP пира. |
| `close-tunnel` | Закрыть активный туннель к VPN IP пира. |
| `change-remote` | Переопределить активный внешний underlay-адрес для туннеля пира. |
| `logout` | Закрыть управляющую сессию. |

### VPN и клиент выхода (`vpn_panel_ctl.go`)

При `vpn_panel.enabled: false` автоматически откатывается напрямую к userspace `exit_client` (флаги macOS PF/DNS требуют `vpn_panel.enabled: true`):

| Подкоманда | Флаги / аргументы |
| --- | --- |
| `vpn-status` | Без аргументов. Показывает состояние VPN, активный выход, `default_action`, очередь выходов, флаги защиты, DNS, физический шлюз, split-маршруты, `route_sets`, `pending_sync` / `direct_suppressed` / `blocking_route_sets`, `exit_nat` и доступные выходы. |
| `vpn-on` | `-exit`, `-exits`, `-default-action` (`exit`\|`direct`), `-killswitch`, `-always-on`, `-ipv6-block`, `-dns`, `-dns-servers`, `-bypass`, `-auto-failover`, `-auto-failback`. Перезаписываются только явно переданные флаги. |
| `vpn-off` | `[-clear-split]`. Выключает default VPN, killswitch, always-on, блокировку IPv6 и управляемый DNS; сохраняет split-маршруты, если не передан `-clear-split`. |
| `vpn-exit` | `<vpn_ip>`. Переключает активный выход в userspace без затрагивания маршрутов ОС, PF и DNS. |
| `vpn-split-add` | `-cidr <cidr> [-via <vpn_ip> \| -direct] [-comment <text>]`. Добавляет или обновляет split-маршрут. |
| `vpn-split-del` | `<cidr>`. Удаляет правило split-маршрута. |
| `vpn-external-ip` | Определяет внешний IP выхода и задержку (таймаут 4s). |

---

## 3. `nebula-cert` и `nebula-service`

### `nebula-cert`

```text
nebula-cert [-version] [-h|-help] <mode> [flags]
```

| Режим | Назначение |
| --- | --- |
| `ca` | Создать сертификат и ключ корневого CA (`-name`, `-curve`, `-duration`, `-groups`, `-ips`, `-subnets`, `-out-crt`, `-out-key`, `-encrypt`). |
| `keygen` | Сгенерировать пару открытого и закрытого ключей хоста (`-curve`, `-out-key`, `-out-pub`). |
| `sign` | Подписать сертификат хоста (`-ca-crt`, `-ca-key`, `-name`, `-ip`, `-networks`, `-groups`, `-subnets`, `-duration`, `-in-pub`, `-out-crt`, `-out-key`, `-out-qr`, `-version`). |
| `sign-subca` | Подписать подчинённый CA (`-ca-crt`, `-ca-key`, `-name`, `-networks`, `-unsafe-networks`, `-groups`, `-duration`, `-out-crt`, `-out-key`, `-out-qr`, `-version`). Нельзя подписать Sub-CA другим Sub-CA. |
| `print` | Вывести поля сертификата и отпечаток SHA-256 (`-path`, `-json`, `-out-qr`). |
| `verify` | Проверить цепочку сертификатов по CA (`-ca`, `-crt`). |

**Поддерживаемые значения `-curve`:** `25519` (по умолчанию), `P256`, а также PQ/гибридные кривые только для v2: `Ed25519-MLKEM768-MLDSA65`, `P384-MLKEM1024-MLDSA87`, `MLKEM1024-MLDSA87`.

### `nebula-service`

Запускает Nebula как нативную системную службу ОС (`kardianos/service`):
```sh
nebula-service -config /etc/nebula/config.yml -service <install|uninstall|start|stop|restart>
```
(`-test` нельзя комбинировать с `-service`.)

---

## 4. Диагностический HTTP API статуса и карты (`status.listen`)

| Эндпоинт | Метод | Ответ |
| --- | --- | --- |
| `/` | `GET` | Редирект `302` на `/status`. |
| `/status` | `GET` | HTML-таблица пиров, пути (`direct` или `relayed`, активный аплинк), RTT, потери и счётчики релеев. |
| `/status.json` | `GET` | JSON `statusReport`, включая `peers`, `counts`, `uplinks`, `exitNat` (если включён), `egressProxy` (если включён) и `proxyRouter` (если включён). |
| `/map` | `GET` | Интерактивный HTML-интерфейс топологии mesh-сети и матрицы линков. |
| `/map.json` | `GET` | JSON графа карты линков и матрицы RTT/потерь/bulk-проб по парам. |
| `/bulk-test` | `GET`, `HEAD`, `POST` | `GET` возвращает последний отчёт 32-КБ bulk-теста; `POST` запускает немедленную проверку (`409`, если уже идёт, `429` с `Retry-After` во время паузы). |

---

## 5. HTTP API Control Plane и Bootstrap

### Контур Admin и Mesh Sync (`control_plane.listen`, по умолчанию `127.0.0.1:4299`)

Админские эндпоинты требуют `X-Dabula-Admin-Token` (и совпадения `Origin`/`Host`, если передан `Origin`):

| Эндпоинт | Метод | Доступ / область | Назначение |
| --- | --- | --- | --- |
| `/` | `GET` | Admin UI | 4-вкладочный Web-конструктор. |
| `/api/cp/topology` | `GET` | Admin token | Возвращает `rev`, `topology`, `raw_yaml` и `public_key`. |
| `/api/cp/topology/validate` | `POST` | Admin token | Валидирует кандидатный YAML/JSON и возвращает структурный diff + `affected_nodes`. |
| `/api/cp/topology` | `PUT` | Admin token | Оптимистично сохраняет (`expected_rev`), компилирует все узлы и архивирует `history/rev-NNNN.yaml`. |
| `/api/cp/history` | `GET` | Admin token | Список сохранённых записей истории ревизий. |
| `/api/cp/history/{rev}` | `GET` | Admin token | Получить YAML исторической ревизии. |
| `/api/cp/rollback/{rev}` | `POST` | Admin token | Повторно валидирует и коммитит историческую ревизию как новую актуальную. |
| `/api/cp/nodes/{id}/compile` | `GET` | Admin token | Компилирует и возвращает YAML узла, подписанный бандл и метаданные. |
| `/api/cp/fleet` | `GET` | Admin token | Объединяет узлы `topology.yaml` с живыми `last_seen`, `rev`, `cert_not_after`, `rollback_reason` и `force_rotate`. |
| `/api/cp/nodes/{id}/force-rotate` | `POST` | Admin token | Помечает узел на немедленную ротацию сертификата при следующем sync ack. |
| `/api/cp/bootstrap/token` | `POST` | Admin token | Создаёт короткоживущий одноразовый токен подключения (`node_id`, `platform`, `ttl`/`ttl_seconds`). |
| `/api/cp/bootstrap/tokens` | `GET` | Admin token | Список активных неистекших токенов (без самих секретов). |
| `/api/cp/bootstrap/tokens/{id}` | `DELETE` | Admin token | Отзывает ожидающий bootstrap-токен. |
| `/api/cp/sync/bundle` | `GET` | Mesh peer IP | `?node_id=<id>&current_rev=<rev>` -> `200` подписанный бандл или `304 Not Modified`. |
| `/api/cp/sync/ack` | `POST` | Mesh peer IP | Сообщает применённый `rev`, `binary_version`, `cert_not_after`, `rollback_reason`; возвращает `current_rev` и `force_rotate`. |
| `/api/cp/sync/route-sets/manifest` | `GET` | Mesh peer IP | Возвращает подписанный Ed25519 манифест `SignedRouteSetManifest` (`"dabula-routeset-manifest-v1\n"`), поддерживает ETag / `304 Not Modified`. |
| `/api/cp/sync/route-sets/files/{name}` | `GET` | Mesh peer IP | Потоково отдаёт сжатый gzip контентно-адресуемый ассет (`?node_id=<id>`). |
| `/api/cp/route-sets/status` | `GET` | Admin token | Возвращает ревизию манифеста `RouteSetMirror`, хэши ассетов и статус обновления. |
| `/api/cp/route-sets/refresh` | `POST` | Admin token | Запускает немедленную загрузку из апстрима, sanity-проверку и переподпись манифеста. |
| `/api/cp/renew/key` | `GET`, `HEAD` | Mesh sync | Возвращает подписанный Ed25519 открытый X25519 DH-ключ Control Plane (`dh_public_key`, `signature`). |
| `/api/cp/renew` | `POST` | Mesh sync | Проверяет PoP (`X25519+HMAC-SHA256` или `P-256` ECDSA), nonce и сдвиг часов; выпускает обновлённый листовой сертификат. |

### Внешний контур Bootstrap (`control_plane.bootstrap_listen`)

Админские маршруты **никогда** не монтируются на этом слушателе:

| Эндпоинт | Метод | Назначение |
| --- | --- | --- |
| `/api/cp/enroll` | `POST` | Поглощает одноразовый токен + `public_key_pem` узла; возвращает подписанный сертификат, PEM CA/Sub-CA, начальный YAML и подписанный бандл. |
| `/bootstrap/install.sh` | `GET` | Однокомандный скрипт установки для Linux/macOS. |
| `/bootstrap/install.ps1` | `GET` | Скрипт установки PowerShell для Windows. |
| `/bootstrap/docker-compose.yml` | `GET` | Шаблон подключения для Docker Compose. |
| `/bootstrap/bin/SHA256SUMS` | `GET`, `HEAD` | Манифест контрольных сумм SHA-256 для кэшированных/зеркальных бинарников. |
| `/bootstrap/bin/{os}/{arch}` | `GET`, `HEAD` | Скачивание проверенного бинарника (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`). |

---

## 6. HTTP API локальной VPN-панели (`vpn_panel.listen`, по умолчанию `127.0.0.1:4288`)

Принудительно требует привязку только к loopback, валидный loopback `Host` и заголовки `X-Nebula-Token` + совпадающий `Origin` для всех `POST`-запросов:

| Эндпоинт | Метод | Назначение |
| --- | --- | --- |
| `/` | `GET` | Встроенный Web UI с поддержкой работы в офлайне. |
| `/api/state` | `GET` | Полный живой снимок `vpnPanelState` (включая `exitClient.{default_action,route_sets,pending_sync,direct_suppressed,blocking_route_sets}`). |
| `/api/vpn` | `POST` | Атомарное обновление `defaultEnabled`/`defaultAction`, `exits`, `activeExit`, `autoFailover`, `autoFailback`, `alwaysOn`, `killswitch`, `blockIPv6`, `manageDNS`, `dnsServers`, `bypassCIDRs`. |
| `/api/exit/select` | `POST` | Мгновенное переключение выхода в userspace (`{"exit": "<vpn_ip>"}`). |
| `/api/exit/explain` | `GET`, `HEAD` | Объясняет маршрутизацию для `?ip=<addr>` без DNS-запросов (`layer`, `decision`, `target`, `rule`, `pending_sync`, `skipped_layers`). |
| `/api/split` | `POST` | Замена `splitRoutes` (`[{"cidr", "via", "direct", "comment"}]`). |
| `/api/external-ip` | `POST` | Проверка внешнего IP выхода и задержки (таймаут `4s`). |
| `/api/load-test` | `POST` | Запуск теста пропускной способности/задержки выхода. |
| `/api/phones` | `GET` | Список записей реестра телефонов, `poolCIDR`, `canIssue`, `revokeAllBefore`. |
| `/api/phones/issue` | `POST` | Выпуск сертификата телефона и QR-payload `dabula1:`/`dabula://`. |
| `/api/phones/reissue` | `POST` | Перевыпуск учётных данных для существующего телефона. |
| `/api/phones/rename` | `POST` | Переименование записи телефона. |
| `/api/phones/revoke` | `POST` | Отзыв сертификата / записи телефона. |
| `/api/phones/sync` | `POST` | Запуск синхронизации реестра телефонов с пирами. |
| `/api/desktop/import/inspect` | `POST` | Разбор и предпросмотр payload `dabula1:` или `dabula://import?p=...`. |
| `/api/desktop/import/save` | `POST` | Валидация и запись импортированной десктопной конфигурации с правами `0600`. |

---

## 7. Основные метрики Prometheus и `go-metrics` (`stats.type: prometheus`)

При включённом `stats.type: prometheus` (с `namespace` и `subsystem`, например `nebula` / `host` -> `nebula_host_*`):

- **Счётчики окна пакетов и повторов (`bits.go`):**
  - `network.packets.lost`, `network.packets.duplicate`, `network.packets.out_of_window` (экспорт в Prometheus под `<namespace>_<subsystem>_network_packets_lost` и т. д.)
- **Счётчики сообщений рукопожатия (при `stats.message_metrics: true`):**
  - `messages.tx.handshake_ix1mlkem`, `messages.rx.handshake_ix1mlkem`
  - `messages.tx.handshake_ixpsk0`, `messages.rx.handshake_ixpsk0`
- **Метрики/счётчики файрвола (`firewall.go`):**
  - `firewall.conntrack.count`, `firewall.rules.version`, `firewall.rules.hash`, `firewall.outgoing.dropped.{local_addr,remote_addr,no_rule}`
- **Счётчики/метрики `exit_nat` + поклиентский коллектор Prometheus:**
  - `exit_nat.rx.packets`, `exit_nat.tx.packets`, `exit_nat.rx.bytes`, `exit_nat.tx.bytes`, `exit_nat.dropped.denied`, `exit_nat.dropped.mtu`, `exit_nat.tcp.active`, `exit_nat.tcp.rejected`, `exit_nat.tcp.dial_errors`, `exit_nat.udp.active`, `exit_nat.udp.rejected`
  - По клиентам (`client_ip`, `client_kind`, `client_name`): `nebula_host_exit_nat_client_rx_bytes_total`, `nebula_host_exit_nat_client_tx_bytes_total`, `nebula_host_exit_nat_client_rx_packets_total`, `nebula_host_exit_nat_client_tx_packets_total`, `nebula_host_exit_nat_client_tcp_active`, `nebula_host_exit_nat_client_udp_active`, `nebula_host_exit_nat_client_info`
- **Счётчики/метрики `egress_proxy` и `proxy_router`:**
  - `egress_proxy.conns.{active,total,socks5,http_connect}`, `egress_proxy.{denied,rejected,dial_errors,protocol_errors}`
  - `proxy_router.conns.{active,total,socks5,http_connect,direct,pool,self_short_circuit}`, `proxy_router.{failovers,denied,rejected,dial_errors,protocol_errors}`
