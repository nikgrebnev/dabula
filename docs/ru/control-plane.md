# Декларативный Control Plane, Live Sync и Split-DNS

Dabula встраивает прямо в единый бинарник `nebula` опциональный Control Plane без внешней БД (`control_plane:`), агента живой синхронизации конфигураций и автопродления сертификатов с Ed25519-подписью (`sync_agent:`), подключаемый Split-DNS-резолвер (`mesh_dns:`), а также подключение узлов одной командой.

![Интерфейс топологии и флота Control Plane](../assets/cp-topology-fleet-ru.png)

## 1. Control Plane (`control_plane:`)

Включите `control_plane:` на маяке (lighthouse) или выделенном узле управления, чтобы компилировать и распространять индивидуальные конфигурации на весь флот из одного декларативного файла `topology.yaml`.

```yaml
control_plane:
  enabled: true
  listen: "127.0.0.1:4299"            # Loopback или mesh IP; Admin UI + Mesh Sync
  bootstrap_listen: "0.0.0.0:4300"    # Опциональный изолированный внешний контур подключения (enrollment)
  public_base_url: "https://cp.example.com"
  topology_path: "/etc/dabula/topology.yaml"
  signing_key_path: "/etc/dabula/cp-ed25519.key"
  # admin_token: ""                   # Опциональный статический токен; если не задан, генерируется 32-байтовый случайный hex
  # allow_non_loopback_admin: false   # Нужен только если listen — не loopback и не mesh IP
  ca_cert: "/etc/nebula/subca.crt"    # Опциональный Sub-CA (позволяет держать ключ корневого CA офлайн)
  ca_key: "/etc/nebula/subca.key"
  root_ca_cert: "/etc/nebula/ca.crt"
  releases_dir: "/var/lib/dabula/releases" # Опциональный локальный каталог BinaryMirror
  # upstream_releases_url: "https://releases.example.com/dabula" # Опциональное HTTPS-зеркало для дозагрузки
```

### Ключи конфигурации времени выполнения

| Ключ | По умолчанию | Горячая перезагрузка | Ограничения и примечания |
| --- | --- | --- | --- |
| `enabled` | `false` | Рестарт | Запускает/останавливает сервер Control Plane. |
| `listen` | `127.0.0.1:4299` | Рестарт | Должен быть loopback или IP из `network.cidr`, если не задано `allow_non_loopback_admin: true`. |
| `bootstrap_listen` | `""` | Рестарт | Опциональный отдельный слушатель только для маршрутов подключения (enrollment) и зеркала бинарников. |
| `public_base_url` | `""` | Рестарт | Обязателен для генерации URL в `install.sh` / `install.ps1` / `docker-compose.yml`; требует `bootstrap_listen`. |
| `topology_path` | `/etc/dabula/topology.yaml` | Рестарт | Путь к авторитетному YAML-файлу топологии (история ревизий хранится рядом в `history/`). |
| `signing_key_path` | `/etc/dabula/cp-ed25519.key` | Рестарт | Закрытый ключ Ed25519 (`0600`) для подписи бандлов и DH-ключей продления; создаётся автоматически при отсутствии. |
| `admin_token` | `""` | Рестарт | Статическое значение `X-Dabula-Admin-Token`. Если не задано, при старте генерируется случайный 32-байтовый hex-токен. |
| `allow_non_loopback_admin` | `false` | Рестарт | Разрешает привязку `listen` за пределами loopback и mesh CIDR. |
| `releases_dir` | `""` | Рестарт | Локальный каталог, раздающий `/bootstrap/bin/{os}/{arch}` и `SHA256SUMS`. |
| `upstream_releases_url` | `""` | Рестарт | Только HTTPS; базовый URL апстрима для кэширования бинарников по требованию с проверкой SHA-256 в `releases_dir`. |
| `ca_cert` | `""` | Рестарт | Сертификат CA или Sub-CA для подписи сертификатов узлов при подключении и продлении (должен задаваться в паре с `ca_key`). |
| `ca_key` | `""` | Рестарт | Закрытый ключ CA или Sub-CA (в паре с `ca_cert`). |
| `root_ca_cert` | `""` | Рестарт | Корневой сертификат CA, распространяемый вместе с `ca_cert`, если `ca_cert` является Sub-CA (ключ корневого CA остаётся офлайн). |

---

## 2. Трёхслойная схема `topology.yaml`

Компилятор объединяет конфигурацию в три слоя: **`network` / `defaults` → `profiles` (по порядку) → `nodes`**.

Ключи верхнего уровня в `topology.yaml`:

| Ключ | Тип | Назначение |
| --- | --- | --- |
| `version` | `int` | Версия схемы (сейчас `1`). |
| `rev` | `uint64` | Монотонный счётчик ревизий, атомарно обновляемый хранилищем при каждом сохранении/откате. |
| `network` | `NetworkConfig` | Параметры всей сети: имя, CIDR, PKI/Sub-CA, MTU, шифр, изоляция, Phone VPN и эндпоинты Control Plane. |
| `defaults` | `DefaultsConfig` | Сетевые значения по умолчанию, наследуемые всеми профилями и узлами (`pki_layout`, `tun_dev`, `tx_queue`, `listen`, `lighthouse`, `relay`, `punchy`, `handshakes`, `timers`, `firewall_conntrack`, `status_port`, `stats`, `logging`, `mesh_dns`, `raw_overrides`). |
| `profiles` | `map[string]NodeProfile` | Переиспользуемые шаблоны ролей/платформ, подключаемые через `profile` или `profiles: [...]`. |
| `exit_groups` | `map[string]ExitGroup` | Именованные упорядоченные пулы выходных узлов (`label`, `exits` по ID узла или VPN IP). |
| `domain_routes` | `[]DomainRoute` | Глобальные правила по суффиксам доменов (`pattern`, `exit_group`, `exit_ip`, `action`), компилируемые в `mesh_dns`. |
| `firewall_policies` | `map[string]FirewallPolicy` | Переиспользуемые наборы входящих/исходящих правил файрвола (`outbound_action`, `inbound_action`, `exit_nat_only_default`, `inbound`, `outbound`). |
| `proxy_routers` | `map[string]ProxyRouterProfile` | Именованные шаблоны `proxy_router` со статическими `upstreams` или динамическим разрешением по DC/группам (`dc`, `node_groups`, `port`), `route_sets` и правилами `cidrs`/`route_sets`/`match_resolved_ip`. |
| `route_set_sources` | `map[string]RouteSetSourceSpec` | Источники списков CIDR/MMDB, управляемые Control Plane (`type`, `url`/`url_env`, `auth_env`, `format`, `archive_member`, `refresh_interval`, sanity-проверки). |
| `pair_mtu` | `[]PairMTUSpec` | Симметричные `/32`-переопределения MTU в `tun.routes` между парами узлов (`nodes: [idA, idB]`, `mtu`). |
| `relay_chains` | `[][]string` | Пары двухпрыжковых релейных цепочек (`[r1, r2]`), компилируемые в двунаправленный `relay.chain_peers`. |
| `nodes` | `[]NodeSpec` | Описания узлов (`id`, `name`, `vpn_ip`, `role`, `profile`/`profiles`, `platform`, `dc`, `groups`, `cert_subnets`, эндпоинты и переопределения). |

### Минимальный пример `topology.yaml` (`10.100.0.0/24`)

```yaml
version: 1
rev: 1
network:
  name: "example-mesh"
  cidr: "10.100.0.0/24"
  dns_domain: "mesh"
  default_mtu: 1380
  low_mtu: 1200
  mobile_mtu: 1280
  cipher: "aes"
  control_plane:
    mesh_url: "http://10.100.0.1:4299"
    bootstrap_url: "https://cp.example.com"
defaults:
  mesh_dns:
    enabled: true
    listen: "127.0.0.1:5353"
    domain: "mesh"
  timers:
    path_probe_interval: "60s"
    bulk_probe_interval: "5m"
    bulk_probe_gate: false
profiles:
  workstation:
    role: "client"
    groups: ["workstations"]
    exit_client:
      exit_group: "eu-exits"
      auto_failover: true
exit_groups:
  eu-exits:
    label: "EU Exit Pool"
    exits: ["eu-fi-1", "de-fra-1"]
domain_routes:
  - pattern: "*.internal.example.com"
    action: "direct"
  - pattern: "*.egress.example.com"
    exit_group: "eu-exits"
firewall_policies:
  base:
    outbound_action: "drop"
    inbound_action: "drop"
    inbound:
      - proto: "icmp"
        host: "any"
nodes:
  - id: "eu-fi-1"
    name: "eu-fi-1"
    vpn_ip: "10.100.0.1"
    role: "lighthouse"
    dc: "fi"
    am_lighthouse: true
    am_relay: true
    public_endpoints: ["198.51.100.10:4242"]
    cert_subnets: ["0.0.0.0/0"]
    exit_nat:
      mode: "internet"
  - id: "de-fra-1"
    name: "de-fra-1"
    vpn_ip: "10.100.0.2"
    role: "exit"
    dc: "de"
    am_relay: true
    public_endpoints: ["203.0.113.20:4242"]
    cert_subnets: ["0.0.0.0/0"]
    exit_nat:
      mode: "internet"
  - id: "laptop-1"
    name: "laptop-1"
    vpn_ip: "10.100.0.10"
    profile: "workstation"
    firewall_policies: ["base"]
```

### Подробный справочник полей (`network`, `defaults`/`profiles`/`nodes`)

- **`network`:** `name`, `cidr`, `dns_domain`, `default_mtu`, `low_mtu`, `mobile_mtu`, `cipher`, `cert_duration`, `ca_cert`, `extra_ca_certs`, `sub_ca_cert`, `sub_ca_key`, `signing_key`, `revoked_fingerprints`, `ipv6_disabled`, `preferred_ranges`, `serve_deny_cidrs`, `isolated_exit_cidrs`, `isolated_exit_allowed_targets`, `isolated_exit_deny_cidrs`, `phone_vpn` (`pool_cidr`, `admin_groups`, `default_ttl`, `state_file`, `exit_group`, `exits`, `issuer_cert`, `issuer_key`, `root_ca_cert`, `peer_ca_cert`), `control_plane` (`mesh_url`, `bootstrap_url`, `public_key`).
- **Поля узлов и профилей:** `role`, `platform`, `dc`, `groups`, `cert_subnets`, `pki_layout`, `pki_dir`, `cert_file_prefix`, `use_extra_cas`, `issuer_cert`, `tun_dev`, `mtu`, `low_mtu`, `tx_queue`, `drop_local_broadcast`, `drop_multicast`, `listen` (`read_buffer`, `write_buffer`, `routines`), `bind_host`, `port`, `uplinks` (`name`, `host`, `port`, `mark`), `hide_private`, `nodirect_cidrs`, `nodirect_hide_local`, `am_lighthouse`, `nobootstrap`, `lighthouse` (`interval`, `roster_group`, `roster_cache`, `link_report_interval`, `map_push_interval`), `am_relay`, `use_relays`, `relays`, `use_map`, `use_chains`, `timers`, `handshakes`, `punchy`, `firewall_conntrack`, `exit_nat`, `egress_proxy`, `proxy_router`, `proxy_router_override`, `exit_client`, `vpn_panel`, `phone_issuer`, `phone_vpn`, `mesh_dns`, `firewall_policies`, `firewall_inbound`, `firewall_outbound`, `firewall_replace_outbound`, `status_port`, `stats`, `logging`, `raw_overrides`.
- **Поля только для узлов (`nodes`):** `id`, `name`, `vpn_ip`, `profile`, `profiles`, `offline`, `revoked`, `revoked_cert_sha`, `public_endpoints`, `lan_endpoints`, `advertise_addrs`, `sync_with`.

---

## 3. Атомарное хранилище, история ревизий и встроенный Web-конструктор

- **Без базы данных:** `Store` сохраняет `topology.yaml` атомарно через запись во временный файл + `fsync` + `rename`, используя оптимистичную блокировку (`expected_rev`) для отклонения конфликтующих правок с кодом `409 Conflict`.
- **Валидация компиляции перед записью:** каждый `PUT /api/cp/topology` или откат проверяет схему, компилирует конфиг для каждого активного узла и прогоняет `ConfigValidator` (аналогично `nebula -test`) до коммита `topology.yaml` и архивации `history/rev-NNNN.yaml`.
- **Встроенный 4-вкладочный Web-конструктор (`GET /` на `control_plane.listen`):**
  1. **Topology & Fleet** — живой статус узлов (окно свежести 3 минуты), текущая и целевая ревизия, причины откатов, триггер ротации сертификата `force-rotate` и генератор одноразовых bootstrap-токенов.
  2. **Nodes & Profiles** — визуальный редактор значений по умолчанию, профилей, узлов и предпросмотр скомпилированного YAML по каждому узлу.
  3. **Groups, Domains & Policies** — визуальное управление `exit_groups`, `domain_routes` и переиспользуемыми `firewall_policies`.
  4. **Raw YAML, Diff & History** — полнофункциональный YAML-редактор, структурный diff (`affected_nodes`, разделение на hot-reload и требующие рестарта правки), просмотр истории ревизий и откат в 1 клик.
- **Переключатель языка EN / RU:** все встроенные веб-интерфейсы (`Control Plane`, `vpn_panel`, `/map`, `/status`) имеют встроенный переключатель **EN / RU** в шапке (`?lang=ru|en`, выбор сохраняется в `localStorage`).

![Raw YAML, Diff и история ревизий](../assets/cp-yaml-diff-history.png)

---

## 4. Двухконтурная модель безопасности

1. **Разделение контуров:**
   - **Контур Admin и Mesh Sync (`control_plane.listen`):** обслуживает `GET /`, `/api/cp/topology*`, `/api/cp/history*`, `/api/cp/rollback/*`, `/api/cp/nodes/*`, `/api/cp/fleet`, `/api/cp/bootstrap/token*`, `/api/cp/route-sets/{status,refresh}` (с админ-аутентификацией) и `/api/cp/sync/*`, `/api/cp/renew*` (с проверкой mesh-пира). Отказывается биндиться на не-loopback и не-mesh адреса, если не задано `allow_non_loopback_admin: true`.
   - **Внешний Bootstrap-контур (`control_plane.bootstrap_listen`):** опциональный отдельный HTTP-слушатель, на котором смонтированы **только** `POST /api/cp/enroll`, `GET /bootstrap/install.sh`, `GET /bootstrap/install.ps1`, `GET /bootstrap/docker-compose.yml` и `GET/HEAD /bootstrap/bin/*`. Админские эндпоинты здесь никогда не публикуются.
2. **Аутентификация администратора и защита от CSRF:** все админские эндпоинты `/api/cp/*` требуют заголовок `X-Dabula-Admin-Token` (сравнение за постоянное время). Запросы на изменение состояния при наличии заголовка `Origin` также обязаны совпадать с `Host`.
3. **Проверка пира Mesh Sync:** `/api/cp/sync/bundle` и `/api/cp/sync/ack` проверяют, что IP-адрес источника HTTP-клиента совпадает с объявленным `vpn_ip` узла в `topology.yaml` (а узлы со статусом `offline` или `revoked` отклоняются с `403`).
4. **Усиленное подключение (enrollment) и зеркало бинарников:**
   - Одноразовые токены подключения — это 256-битные случайные секреты, хранящиеся в памяти **только в виде SHA-256-хэшей** с коротким сроком жизни (по умолчанию `30m`, ограничивается диапазоном `1m..24h`), которые атомарно сжигаются под блокировкой при первом использовании.
   - `BinaryMirror` раздаёт `/bootstrap/bin/SHA256SUMS` и `/bootstrap/bin/{os}/{arch}` (строгий белый список: `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`), допускает апстримы и редиректы только по HTTPS и проверяет контрольные суммы SHA-256 перед кэшированием или выполнением.

---

## 5. Живая синхронизация конфигов и 45-секундный Dead Man's Switch (`sync_agent:`)

Управляемые узлы опрашивают `GET /api/cp/sync/bundle?node_id=<id>&current_rev=<rev>`, проверяют `Ed25519`-подпись бандла по `control_plane_public_key`, локально валидируют скомпилированный YAML и применяют обновления:

```yaml
sync_agent:
  enabled: true
  control_plane_url: "http://10.100.0.1:4299"
  network_id: "example-mesh"
  node_id: "laptop-1"
  control_plane_public_key: "<base64-ed25519-pubkey>"
  config_path: "/etc/nebula/config.yaml"
  state_dir: "/var/lib/dabula/sync"
  poll_interval: 30s
  rollback_timeout: 45s
  auto_apply: true
```

### Горячая перезагрузка и откат по Dead Man's Switch

- **Изменения с горячей перезагрузкой** (например, правила файрвола, выходы `exit_client`/`exit_groups`/`default_action`/`route_sets`, `proxy_router` `route_sets`/правила, `mesh_dns`, `timers`, `pki.blocklist`) применяются внутри процесса без разрыва активных туннелей (`exit_client.direct_mode` остаётся структурным). При этом `exit_groups`, в которых все участники отфильтрованы по собственному IP узла, сохраняют не-nil пустой массив `[]` (никогда не `null`), чтобы исключить случайный откат.
- **Структурные изменения** (порты слушателей, `tun`, шифр, `uplinks`, `exit_client.direct_mode`) активируют Dead Man's Switch:
  1. `sync_agent` сохраняет рабочий конфиг в `<state_dir>/last_known_good.yml` и записывает `<state_dir>/pending_rollback.json` (`0600`) **до** применения нового конфига.
  2. В течение `rollback_timeout` (по умолчанию `45s`) проба связности проверяет доступность Control Plane каждые `3s`.
  3. Если доступность подтверждена, `pending_rollback.json` удаляется, а `last_good_rev` обновляется в `sync_state.json`.
  4. Если таймер истёк без связи с Control Plane — или процесс упал и перезапустился под **Docker**, **systemd** или **launchd** — Dead Man's Switch и предстартовое восстановление `nebula` автоматически возвращают `last_known_good.yml` и помечают `failed_rev`, чтобы узел не ушёл в цикл падений (boot-loop) на битой ревизии.
- При `auto_apply: false` проверенные бандлы буферизуются до ручного подтверждения (например, через `ApprovePendingSync` на мобильных устройствах).

### Зеркало Route-Set, манифест Ed25519 и контентно-адресуемое хранилище `RouteSetBlobStore`

Для крупных GeoIP/CIDR таблиц маршрутизации (`exit_client.route_sets` и `proxy_router.route_sets`, ссылающихся на `asset: <name>`) Control Plane выступает единым SSRF-защищённым зеркалом и подписывающим узлом, поэтому управляемые ноды никогда не скачивают внешние URL напрямую:

1. **Безопасное объявление `route_set_sources` в `topology.yaml` (без секретов):** задавайте `type: cidr|mmdb`, `format: raw|gz|tar.gz` (плюс опционально `archive_member`), `refresh_interval` и sanity-ворота (`min_prefixes`, `max_prefixes`, `must_match`, `must_not_match`). Сырые userinfo или секретные query-параметры в `url` отклоняются — используйте `url_env` / `auth_env` через переменные окружения или файл учётных данных с правами `0600` (`RouteSetCredsPath`).
2. **Подписанный манифест и раздача в mesh (`:4299`):** `RouteSetMirror` валидирует скачанные таблицы по границам CIDR/MMDB, сохраняет контентно-адресуемые `.gz`/raw блобы и подписывает строго монотонный `SignedRouteSetManifest` с доменом Ed25519 `"dabula-routeset-manifest-v1\n"`. Узлы опрашивают `GET /api/cp/sync/route-sets/manifest` (ETag/`304`) и скачивают только используемые ассеты по `GET /api/cp/sync/route-sets/files/{name}`. Администраторы проверяют и обновляют зеркало через `GET /api/cp/route-sets/status` и `POST /api/cp/route-sets/refresh`.
3. **Развязанный согласователь `SyncAgent` и `RouteSetBlobStore`:** `sync_agent` выполняет синхронизацию ассетов асинхронно вне блокировок конфига, проверяет SHA-256 и анти-откат `manifest_rev` и сохраняет файлы в `<state_dir>/route_sets/` (`blobs/<sha256>` + `owners/<ownerID>.json`). На холодном старте и запуске мобильного `MultiNode` вызов `VerifyOfflineOwner` проверяет кэшированные блобы до `Start()`, а сборщик мусора по счётчикам ссылок владельцев удаляет неиспользуемые блобы.

---

## 6. Автопродление сертификатов внутри mesh-сети

Включите `auto_renew: true` в секции `sync_agent:`, чтобы ротировать ключи и сертификаты узлов прямо внутри mesh-сети без ручного вмешательства и передачи закрытых ключей:

```yaml
sync_agent:
  auto_renew: true
  renew_before: 336h          # Продление за 14 дней до истечения сертификата
  renew_check_interval: 6h
```

1. **Локальная генерация ключа:** когда `time.Until(cert.NotAfter) <= renew_before` (либо Control Plane выставил `force_rotate: true` в `POST /api/cp/sync/ack`), узел локально генерирует новую пару ключей. Новый закрытый ключ **никогда** не покидает узел.
2. **Доказательство владения (Proof-of-Possession, `POST /api/cp/renew`):** узел формирует канонический payload с разделением доменов (`"dabula-renew-v1\n" + JSON{node_id, new_public_key_pem, timestamp, nonce}`) и доказывает владение своим **текущим** закрытым ключом:
   - **Curve25519:** запрашивает подписанный Ed25519 открытый X25519 DH-ключ Control Plane (`GET /api/cp/renew/key`), вычисляет общий секрет по X25519 ECDH и считает `HMAC-SHA256(shared, canonicalPayload)`.
   - **Curve P-256:** подписывает `canonicalPayload` напрямую с помощью ECDSA P-256.
3. **Защита от повторов и рассинхронизации часов:** запросы проверяют допустимый сдвиг времени (`±5m`) и одноразовые nonce (TTL `11m`, максимум 64 на узел).
4. **Офлайн-корневой CA через Sub-CA:** настройка `control_plane.ca_cert`, `control_plane.ca_key` и `control_plane.root_ca_cert` позволяет Control Plane выпускать обновлённые листовые сертификаты промежуточным CA, оставляя ключ корневого CA полностью офлайн.
5. **Атомарная активация:** узел атомарно записывает обновлённый закрытый ключ + листовой сертификат (+ `issuer_cert` при использовании Sub-CA) с правами `0600` и перезагружает PKI по `SIGHUP` без разрыва существующих туннелей.

---

## 7. Подключаемый Split-DNS (`mesh_dns:`)

`mesh_dns` встраивает UDP+TCP-резолвер на базе `miekg/dns` внутрь Nebula без модификации системного `/etc/resolv.conf` (по умолчанию выключен):

```yaml
mesh_dns:
  enabled: true
  listen: "127.0.0.1:5353"
  domain: "mesh"
  upstreams: ["1.1.1.1:53", "8.8.8.8:53"]
  min_ttl: 60s
  max_ttl: 1h
  host_ttl: 30s
  # hosts:
  #   eu-fi-1: ["10.100.0.1"]
  # exit_groups:
  #   eu-exits: ["10.100.0.1", "10.100.0.2"]
  domain_routes:
    - pattern: "*.internal.example.com"
      action: "direct"
    - pattern: "*.egress.example.com"
      exit_group: "eu-exits"
    - pattern: "specific.example.org"
      exit_ip: "10.100.0.2"
```

- **Разрешение `*.mesh` без утечек:** запросы под `*.<domain>` (например, `eu-fi-1.mesh`) разрешаются локально из `hosts` / скомпилированных таблиц узлов с `host_ttl` (по умолчанию `30s`) и никогда не уходят во внешние резолверы.
- **Динамическая инъекция split-маршрутов:** совпавшие `domain_routes` разрешаются через апстрим (через целевой exit при задании `exit_group`/`exit_ip` либо напрямую при `action: direct`) и вставляют ограниченные по TTL (`min_ttl..max_ttl`) маршруты `/32` и `/128` прямо в динамическую таблицу split-маршрутизации `exit_client`.

---

## 8. Подключение узла одной командой и десктопный импорт

1. **Автономная локальная генерация ключей** (бинарник `nebula-cert` не требуется):
   ```sh
   nebula -keygen -out-key /etc/nebula/node.key -out-pub /etc/nebula/node.pub
   ```
2. **Команда одноразового подключения** (Linux/macOS `install.sh`, Windows `install.ps1` или `docker-compose.yml` с `bootstrap_listen`):
   ```sh
   curl -fsSL 'https://cp.example.com/bootstrap/install.sh' | sudo sh -s -- --token '<one-time-token>'
   ```
   Скрипт скачивает проверенный бинарник с `/bootstrap/bin/{os}/{arch}` (сверяя `SHA256SUMS`), локально генерирует пару ключей через `nebula -keygen`, отправляет в `POST /api/cp/enroll` только открытый ключ, атомарно записывает сертификаты и начальный конфиг через `nebula -enroll-apply - -config-dir /etc/nebula` и устанавливает сервис `systemd` или `launchd`.
3. **Импорт десктопного профиля (`vpn_panel`):** вставьте payload `dabula1:...` или deep-link `dabula://import?p=...` в форму **Import Desktop Profile** в `vpn_panel` (`/api/desktop/import/inspect` -> `/api/desktop/import/save`), чтобы просмотреть эндпоинты и сохранить десктопный конфиг с правами `0600`.
