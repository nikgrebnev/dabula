# Руководство по развёртыванию кластера Dabula (для LLM / AI-агентов)

> Детерминированная инструкция для ИИ-агентов (Claude, Gemini, Codex и др.) по быстрому развёртыванию рабочего кластера **Dabula** (production-форк Slack Nebula) без угадывания. Все правила, команды, эндпоинты и ограничения валидации проверены по исходному коду Go и `docs/en/config-reference.md`.

---

## 1. Где брать индексы, схемы и артефакты

### Репозитории и портал документации
- **Основной репозиторий:** `https://github.com/nikgrebnev/dabula` (ветка `main`)
- **Зеркало на базе upstream:** `https://github.com/nikgrebnev/nebula` (ветка `dabula/v1.12`)
- **Портал документации:** `https://nikgrebnev.github.io/dabula/`
- **Визуальный конструктор конфигов:** `https://nikgrebnev.github.io/dabula/constructor/`

### Машиночитаемые индексы и схемы (читать в первую очередь)
| Артефакт | Raw URL на GitHub | GitHub Pages URL | Назначение |
| --- | --- | --- | --- |
| Компактный индекс (`llms.txt`) | `https://raw.githubusercontent.com/nikgrebnev/dabula/main/llms.txt` | `https://nikgrebnev.github.io/dabula/llms.txt` | Компактная карта всех документов, сценариев и схем в формате `llmstxt.org` — загрузить первым. |
| Полный бандл (`llms-full.txt`) | `https://raw.githubusercontent.com/nikgrebnev/dabula/main/llms-full.txt` | `https://nikgrebnev.github.io/dabula/llms-full.txt` | Единый консолидированный файл с базовой технической документацией Dabula. |
| JSON-схема (`config-schema.json`) | `https://raw.githubusercontent.com/nikgrebnev/dabula/main/docs/llm/config-schema.json` | `https://nikgrebnev.github.io/dabula/llm/config-schema.json` | JSON Schema Draft 2020-12 для `config.yml` и `topology.yaml`. |
| LLM-гайд по кластеру (EN) | `https://raw.githubusercontent.com/nikgrebnev/dabula/main/docs/llm/cluster-deployment.md` | `https://nikgrebnev.github.io/dabula/#/llm/cluster-deployment` | Английская версия этого руководства. |
| LLM-гайд по кластеру (RU) | `https://raw.githubusercontent.com/nikgrebnev/dabula/main/docs/llm/cluster-deployment.ru.md` | `https://nikgrebnev.github.io/dabula/#/llm/cluster-deployment.ru` | Русскоязычное зеркало этого руководства. |

### Бинарники, сборка из исходников, Docker и Android
- **Готовые релизы (Linux, macOS, Windows):** `https://github.com/nikgrebnev/dabula/releases/latest` (содержит статические бинарники `dabula-linux-amd64`, `dabula-linux-arm64`, `dabula-darwin-amd64`, `dabula-darwin-arm64`, `dabula-windows-amd64.exe` и `SHA256SUMS`):
  ```sh
  curl -fsSLO https://github.com/nikgrebnev/dabula/releases/latest/download/dabula-linux-amd64
  curl -fsSLO https://github.com/nikgrebnev/dabula/releases/latest/download/SHA256SUMS
  sha256sum -c --ignore-missing SHA256SUMS
  ```
- **Детерминированная сборка из исходников (`CGO_ENABLED=0`):**
  ```sh
  git clone https://github.com/nikgrebnev/dabula.git
  cd dabula
  VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Build=${VERSION}" -o nebula ./cmd/nebula
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Build=${VERSION}" -o nebula-cert ./cmd/nebula-cert
  ```
- **Docker-образ (`ghcr.io/nikgrebnev/dabula:latest`):**
  ```sh
  docker run --rm --cap-add=NET_ADMIN --device=/dev/net/tun \
    -v /etc/nebula:/etc/nebula:ro \
    -p 4242:4242/udp \
    ghcr.io/nikgrebnev/dabula:latest -config /etc/nebula/config.yml
  ```
- **Android-клиент (`dabula-android`):** `https://github.com/nikgrebnev/dabula-android/releases/latest` (до 8 одновременных сетей, маршрутизация по UID приложений, мобильный `mesh_dns`, импорт QR `dabula1:`/`dabula://`).

---

## 2. Жёсткие инварианты (НИКОГДА не нарушать)

Запуск и `nebula -test` отклоняют любые нарушения следующих правил:

1. **Блокировка `routines` при мульти-аплинках:** Когда задан непустой `listen.uplinks`, на верхнем уровне **обязателен `routines: 1`** (`listen.uplinks needs routines: 1`).
2. **Лимит аплинков:** `listen.uplinks` допускает **не более 4 записей** (`maxUplinks = 4`), каждая с уникальным `name` и уникальной ненулевой парой `host:port`.
3. **Порт первого аплинка на lighthouse:** При `lighthouse.am_lighthouse: true` поле **`listen.uplinks[0].port` НЕ МОЖЕТ быть `0`** (требуется фиксированный ненулевой порт, например `51821`; дополнительные `uplinks[1..3]` могут использовать `port: 0`). При `am_lighthouse: true` список `lighthouse.hosts` должен быть пустым.
4. **Игнорирование `listen.host`/`listen.port`:** Когда задан `listen.uplinks`, верхнеуровневые `listen.host` и `listen.port` **игнорируются** (в `topology.yaml` одновременное задание `port` и `uplinks` на узле/профиле запрещено).
5. **Только loopback для `vpn_panel`:** `vpn_panel.listen` (по умолчанию `127.0.0.1:4288`) **ОБЯЗАН** разрешаться строго в loopback (`127.0.0.0/8`, `::1` или loopback `localhost`). Маски (`0.0.0.0`, `::`, `:4288`) и не-loopback адреса отклоняются при старте и `-test`.
6. **Разделение контуров Control Plane:**
   - `control_plane.listen` (по умолчанию `127.0.0.1:4299`) **ОБЯЗАН** слушать loopback или IP внутри `network.cidr`, если явно не задано `allow_non_loopback_admin: true`.
   - `control_plane.bootstrap_listen` — отдельный внешний контур регистрации (монтирует только `POST /api/cp/enroll` и `/bootstrap/*`; админ-маршруты туда не попадают). Задание `control_plane.public_base_url` требует непустого `bootstrap_listen`.
7. **Ограничения слушателей прокси:**
   - `egress_proxy.listen` **ОБЯЗАН** быть одним из собственных overlay VPN IP из сертификата узла (не `0.0.0.0`/`::`), и минимум один из флагов `allow_socks5` / `allow_http_connect` должен быть `true`.
   - `proxy_router.listeners[].listen` **ОБЯЗАН** слушать loopback, RFC1918, ULA или собственный overlay IP (без `0.0.0.0`, порта `0` и дубликатов), и не может задавать одновременно `default_pool` и `default_action`.
8. **Модификатор `exit_nat_only`:** `firewall.inbound[].exit_nat_only: true` должен быть булевым, допустим **только** в `firewall.inbound` (отклоняется в `outbound`), а в `topology.yaml` требует включённого `exit_nat` на этом узле.
9. **Единый шифр и семейство сертификатов в mesh:** `cipher` (`aes` или `chachapoly`) **ОБЯЗАН** совпадать на всех узлах и lighthouse. Постквантовые v2-кривые (`Ed25519-MLKEM768-MLDSA65`, `P384-MLKEM1024-MLDSA87`, `MLKEM1024-MLDSA87`) требуют v2-сертификатов от того же CA на всех узлах сети.
10. **Обязательная предпроверка:** `nebula -test -config <file>` **ОБЯЗАН** завершиться с кодом `0` перед запуском, перезапуском или сохранением конфигурации.
11. **Параметры, не поддерживающие горячую перезагрузку (`RestartRequired`):** `SIGHUP` / `nebula ctl reload` **НЕ** перезагружает `listen.uplinks`, `routines`, `listen.host`, `listen.port`, `listen.batch`, `listen.udp_offloads`, `cipher`, `lighthouse.am_lighthouse`, `lighthouse.interval`, `lighthouse.serve_dns`, `tun.disabled`, `tun.dev`, `tun.tx_queue`, `tun.use_offloads`, `tun.pin_threads`, `tun.mtu` (вне Linux), `handshakes.{try_interval,retries,cached_packets,max_pending_responders,max_responders_per_peer}`, `status.listen`, `exit_nat.enabled`, `exit_client.direct_mode`, `egress_proxy.{enabled,listen}`, `proxy_router.{enabled,listeners[].listen}`, `vpn_panel.{enabled,listen,state_dir}`, `phone_vpn.{enabled,state_file}`, `control_plane.*`, `sync_agent.*`. При их изменении нужен перезапуск процесса.
12. **Инвариант QoS для macOS `LaunchDaemon`:** В plist для macOS **ОБЯЗАТЕЛЬНО** задать `<key>ProcessType</key><string>Interactive</string>` и `<key>Nice</key><integer>-10</integer>` (см. `examples/service_scripts/nebula.plist`). **НИКОГДА** не используйте `ProcessType=Background` — фоновый QoS (`PRI 4T`) привязывает процесс к Efficiency-ядрам, вызывая многосекундные паузы, потери UDP и ложные переключения `exit_client`.
13. **Никогда не распыляйте пакеты одного TCP-потока по разным UDP-портам:** Попакетное разбрасывание по портам вызывает переупорядочивание пакетов, дублирующие ACK, ложные Fast Retransmit и обвал `cwnd`. `listen.uplinks` в Dabula привязывает каждый туннель к **одному активному аплинку** через `path_probe` + `bulk_probe_gate`. Если однопоточный TCP (`iperf3`) даёт ~20–30 Мбит/с, а `iperf3 -P 5` даёт 100+ Мбит/с, причина — фоновые ~0.1% потерь + Linux TCP `CUBIC`: включите **`net.core.default_qdisc=fq`** и **`net.ipv4.tcp_congestion_control=bbr`** на обоих концах.
14. **Инварианты `route_sets` и split-маршрутизации:** `exit_client.default_enabled` и `exit_client.default_action` взаимоисключающи; правила слушателей `proxy_router` не могут смешивать `domains` с `cidrs`/`route_sets`/`match_resolved_ip`; `route_set_sources[].url` в `topology.yaml` **НЕ ДОЛЖЕН** содержать userinfo или секретные query-параметры (используйте `url_env`/`auth_env` или файл с правами `0600`). Незагруженные обязательные (`optional: false`) `via`/`drop` route sets работают fail-closed (`pending_sync: true`, подавляя `direct`).

---

## 3. Детерминированные рецепты развёртывания

Во всех рецептах используются синтетические адреса RFC 5737 / RFC 1918 (`10.100.0.0/24`, `198.51.100.10`, `203.0.113.21`, `cp.example.com`). Подставьте реальные адреса целевой среды.

### Рецепт A — Быстрый 3-узловой Mesh + Anti-DPI Multi-Port

Подходит для развёртывания 1 lighthouse (`eu-fi-1`: `10.100.0.1`, внешний `198.51.100.10`) и 2 пиров (`ru-msk-1`: `10.100.0.11`, `de-fra-1`: `10.100.0.12`) поверх каналов, где DPI/TSPU режет UDP на `:4242` или после ~16 КБ.

1. **Сгенерируйте PKI на доверенной админ-машине (не копируйте `ca.key` на узлы):**
   ```sh
   mkdir -p pki && cd pki
   nebula-cert ca -name "example-mesh" -duration 43800h -out-crt ca.crt -out-key ca.key
   nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "eu-fi-1"  -ip "10.100.0.1/24"  -groups "mesh,lighthouses" -out-crt eu-fi-1.crt  -out-key eu-fi-1.key
   nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "ru-msk-1" -ip "10.100.0.11/24" -groups "mesh,ops"         -out-crt ru-msk-1.crt -out-key ru-msk-1.key
   nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "de-fra-1" -ip "10.100.0.12/24" -groups "mesh,ops"         -out-crt de-fra-1.crt -out-key de-fra-1.key
   chmod 0600 *.key
   ```

2. **Конфиг Lighthouse `/etc/nebula/config.yml` на `eu-fi-1` (мульти-порт, вне `:4242`, `uplinks[0].port != 0`):**
   ```yaml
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
     advertise_addrs:
       - "198.51.100.10:51821"
       - "198.51.100.10:51822"
       - "198.51.100.10:51823"
   routines: 1
   listen:
     read_buffer: 4194304
     write_buffer: 4194304
     uplinks:
       - {name: port-a, host: 0.0.0.0, port: 51821}
       - {name: port-b, host: 0.0.0.0, port: 51822}
       - {name: port-c, host: 0.0.0.0, port: 51823}
   punchy:
     punch: true
     respond: true
   tun:
     disabled: false
     dev: nebula0
     mtu: 1300
     tx_queue: 5000
   timers:
     path_probe_interval: 20s
     path_probe_margin: 10ms
     bulk_probe_interval: 2m
     bulk_probe_gate: true
   status:
     listen: 127.0.0.1:4280
   firewall:
     outbound_action: drop
     inbound_action: drop
     outbound:
       - {port: any, proto: any, host: any}
     inbound:
       - {port: any, proto: icmp, host: any}
   ```

3. **Конфиг пиров `/etc/nebula/config.yml` на `ru-msk-1` и `de-fra-1` (3 эфемерных аплинка `port: 0` + `routines: 1`):**
   ```yaml
   pki:
     ca: /etc/nebula/ca.crt
     cert: /etc/nebula/ru-msk-1.crt   # на de-fra-1 заменить на de-fra-1.crt
     key: /etc/nebula/ru-msk-1.key    # на de-fra-1 заменить на de-fra-1.key
   static_host_map:
     "10.100.0.1":
       - "198.51.100.10:51821"
       - "198.51.100.10:51822"
       - "198.51.100.10:51823"
   lighthouse:
     am_lighthouse: false
     interval: 60
     hosts: ["10.100.0.1"]
     link_report_interval: 15s
   routines: 1
   listen:
     read_buffer: 4194304
     write_buffer: 4194304
     uplinks:
       - {name: p1, host: 0.0.0.0, port: 0}
       - {name: p2, host: 0.0.0.0, port: 0}
       - {name: p3, host: 0.0.0.0, port: 0}
   punchy:
     punch: true
     respond: true
   tun:
     disabled: false
     dev: nebula0
     mtu: 1300
     tx_queue: 5000
   timers:
     path_probe_interval: 20s
     path_probe_margin: 10ms
     bulk_probe_interval: 2m
     bulk_probe_gate: true
   status:
     listen: 127.0.0.1:4280
   firewall:
     outbound_action: drop
     inbound_action: drop
     outbound:
       - {port: any, proto: any, host: any}
     inbound:
       - {port: any, proto: icmp, host: any}
       - {port: 22, proto: tcp, group: ops}
   ```

4. **Проверьте конфиг, включите Linux BBR + `fq` и запустите сервис на каждом узле:**
   ```sh
   sudo nebula -test -config /etc/nebula/config.yml
   sudo sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr \
     net.core.rmem_max=16777216 net.core.wmem_max=16777216
   sudo install -m 0644 examples/service_scripts/nebula.service /etc/systemd/system/nebula.service
   sudo systemctl daemon-reload && sudo systemctl enable --now nebula
   ```

5. **Проверьте связность и 32 КБ anti-DPI пробы:**
   ```sh
   ping -c 4 10.100.0.1
   ping -c 4 10.100.0.12
   curl -s -X POST http://127.0.0.1:4280/bulk-test | jq .
   curl -s http://127.0.0.1:4280/status.json | jq '.uplinks, .peers[] | {ip, path, rttMs, bulk}'
   ```

---

### Рецепт B — Полный Control Plane + Sub-CA + 1-командный Bootstrap кластера

Декларативное управление флотом (`topology.yaml`), офлайн Root CA через двухуровневый Sub-CA, `sync_agent` с 45-секундным Dead Man's Switch откатом, `auto_renew` и `mesh_dns`.

1. **Создайте офлайн Root CA + Sub-CA + сертификат узла Control Plane:**
   ```sh
   mkdir -p pki && cd pki
   nebula-cert ca -name "example-mesh Root CA" -duration 43800h -out-crt ca.crt -out-key ca.key
   nebula-cert sign-subca -ca-crt ca.crt -ca-key ca.key \
     -name "fleet-subca" -networks "10.100.0.0/24" -unsafe-networks "0.0.0.0/0,::/0" \
     -groups "mesh,lighthouses,exits,workstations,ops" -duration 17520h \
     -out-crt subca.crt -out-key subca.key
   cat ca.crt subca.crt > ca-bundle.crt
   nebula-cert sign -ca-crt subca.crt -ca-key subca.key \
     -name "eu-fi-1" -ip "10.100.0.1/24" -groups "mesh,lighthouses,ops" \
     -out-crt eu-fi-1.crt -out-key eu-fi-1.key
   chmod 0600 *.key
   # Уберите ca.key в офлайн-хранилище; скопируйте ca.crt, ca-bundle.crt, subca.crt, subca.key, eu-fi-1.{crt,key} на eu-fi-1:/etc/nebula/
   ```

2. **Создайте `/etc/nebula/config.yml` и `/etc/dabula/topology.yaml` на `eu-fi-1`:**
   - `/etc/nebula/config.yml`:
     ```yaml
     pki:
       ca: /etc/nebula/ca-bundle.crt
       cert: /etc/nebula/eu-fi-1.crt
       key: /etc/nebula/eu-fi-1.key
       issuer_cert: /etc/nebula/subca.crt
     static_host_map: {}
     lighthouse:
       am_lighthouse: true
       interval: 60
       link_report_interval: 15s
       map_push_interval: 15s
     listen:
       host: 0.0.0.0
       port: 4242
       read_buffer: 4194304
       write_buffer: 4194304
     punchy: {punch: true, respond: true}
     tun: {disabled: false, dev: nebula0, mtu: 1400, tx_queue: 5000}
     control_plane:
       enabled: true
       listen: "10.100.0.1:4299"
       bootstrap_listen: "0.0.0.0:4300"
       public_base_url: "https://cp.example.com"
       topology_path: "/etc/dabula/topology.yaml"
       signing_key_path: "/etc/dabula/cp-ed25519.key"
       admin_token: "<32-byte-random-hex-token>"   # или опустите для автогенерации при старте
       ca_cert: "/etc/nebula/subca.crt"
       ca_key: "/etc/nebula/subca.key"
       root_ca_cert: "/etc/nebula/ca.crt"
       releases_dir: "/var/lib/dabula/releases"
     mesh_dns:
       enabled: true
       listen: "127.0.0.1:5353"
       domain: "mesh"
       upstreams: ["1.1.1.1:53", "8.8.8.8:53"]
     status: {listen: 127.0.0.1:4280}
     firewall:
       outbound_action: drop
       inbound_action: drop
       outbound: [{port: any, proto: any, host: any}]
       inbound:
         - {port: any, proto: icmp, host: any}
         - {port: 4299, proto: tcp, group: mesh}
     ```
   - `/etc/dabula/topology.yaml`:
     ```yaml
     version: 1
     rev: 1
     network:
       name: "example-mesh"
       cidr: "10.100.0.0/24"
       dns_domain: "mesh"
       default_mtu: 1400
       cipher: "aes"
       cert_duration: "8760h"
       control_plane:
         mesh_url: "http://10.100.0.1:4299"
         bootstrap_url: "https://cp.example.com"
     defaults:
       pki_layout: "linux"
       pki_dir: "/etc/nebula"
       tun_dev: "nebula0"
       listen: {read_buffer: 4194304, write_buffer: 4194304, routines: 1}
       timers: {path_probe_interval: "20s", path_probe_margin: "10ms", bulk_probe_interval: "5m", bulk_probe_gate: true}
       mesh_dns: {enabled: true, listen: "127.0.0.1:5353", domain: "mesh", upstreams: ["1.1.1.1:53", "8.8.8.8:53"], min_ttl: "60s", max_ttl: "1h"}
     firewall_policies:
       base-mesh:
         outbound_action: "drop"
         inbound_action: "drop"
         inbound:
           - {proto: "icmp", host: "any"}
           - {proto: "tcp", port: "22", group: "ops"}
         outbound:
           - {proto: "any", port: "any", host: "any"}
     profiles:
       worker:
         role: "worker"
         groups: ["mesh", "ops"]
         firewall_policies: ["base-mesh"]
     nodes:
       - id: "eu-fi-1"
         name: "eu-fi-1"
         vpn_ip: "10.100.0.1"
         role: "lighthouse"
         am_lighthouse: true
         am_relay: true
         port: 4242
         groups: ["mesh", "lighthouses", "ops"]
         public_endpoints: ["198.51.100.10:4242"]
         firewall_policies: ["base-mesh"]
       - id: "ru-msk-1"
         name: "ru-msk-1"
         vpn_ip: "10.100.0.11"
         profile: "worker"
     ```

3. **Проверьте и запустите узел Control Plane (опубликуйте `:4300` за TLS как `https://cp.example.com`):**
   ```sh
   sudo nebula -test -config /etc/nebula/config.yml
   sudo systemctl enable --now nebula
   ```

4. **Выпустите одноразовый bootstrap-токен (`POST /api/cp/bootstrap/token`):**
   ```sh
   curl -fsS -X POST http://10.100.0.1:4299/api/cp/bootstrap/token \
     -H "X-Dabula-Admin-Token: <admin_token>" \
     -H "Content-Type: application/json" \
     -d '{"node_id":"ru-msk-1","platform":"linux","ttl":"30m"}' | jq .
   ```

5. **Выполните однокомандный bootstrap на рабочем узле (`ru-msk-1`):**
   ```sh
   curl -fsSL 'https://cp.example.com/bootstrap/install.sh' | sudo sh -s -- --token '<one-time-token>'
   ```
   Скрипт проверяет `SHA256SUMS` бинарника, локально генерирует ключ через `nebula -keygen`, отправляет только публичный ключ в `POST /api/cp/enroll`, атомарно применяет подписанный бандл через `nebula -enroll-apply` и запускает `nebula` с `sync_agent` и `mesh_dns`.

6. **Проверьте синхронизацию флота и Split-DNS (`mesh_dns`):**
   ```sh
   curl -fsS -H "X-Dabula-Admin-Token: <admin_token>" http://10.100.0.1:4299/api/cp/fleet | jq '.nodes[] | {id, online, rev, rollback_reason}'
   dig @127.0.0.1 -p 5353 eu-fi-1.mesh +short
   ```

---

### Рецепт C — Exit VPN-шлюз + изолированные клиенты

Embedded gVisor `exit_nat` без настройки `ip_forward`/`iptables` на хосте и с жёсткой изоляцией гостевых клиентов друг от друга и от сервисов exit-узла.

1. **Подпишите сертификат exit-узла с `-subnets "0.0.0.0/0,::/0"` и клиентский сертификат в изолированном пуле `10.100.0.128/25`:**
   ```sh
   nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "de-fra-1" \
     -ip "10.100.0.21/24" -subnets "0.0.0.0/0,::/0" -groups "mesh,exits" \
     -out-crt de-fra-1.crt -out-key de-fra-1.key
   nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "guest-1" \
     -ip "10.100.0.129/24" -groups "exit-guests" \
     -out-crt guest-1.crt -out-key guest-1.key
   ```

2. **Пропишите одинаковый `isolated_exit_cidrs` на Lighthouse и на Exit-узле (`de-fra-1`):**
   ```yaml
   isolated_exit_cidrs:
     - "10.100.0.128/25"
   isolated_exit_allowed_targets:
     - "10.100.0.1"    # lighthouse
     - "10.100.0.21"   # exit-узел
   ```

3. **Включите `exit_nat` и `exit_nat_only: true` на Exit-узле (`de-fra-1`, `10.100.0.21`):**
   ```yaml
   exit_nat:
     enabled: true
     mtu: 0
     allow_cidrs: []          # Без deny_cidrs по умолчанию блокируются RFC1918/CGNAT/link-local/ULA
     max_tcp_conns: 4096
     max_udp_sessions: 4096
     icmp_enabled: true
   status: {listen: 127.0.0.1:4280}
   firewall:
     outbound_action: drop
     inbound_action: drop
     outbound:
       - {port: any, proto: any, host: any}
     inbound:
       - {port: any, proto: icmp, group: mesh}
       - {port: any, proto: any, group: exit-guests, local_cidr: 0.0.0.0/0, exit_nat_only: true}
   ```
   `exit_nat_only: true` гарантирует, что `exit-guests` могут выходить наружу через `exit_nat`, но **не могут** подключиться к собственному overlay IP/сервисам exit-узла (SSH/API) или другим изолированным пирам.

4. **Настройте `exit_client` (и при необходимости loopback `vpn_panel`) на клиенте (`guest-1`, `10.100.0.129`):**
   ```yaml
   exit_client:
     default_enabled: true
     exits: ["10.100.0.21"]
     auto_failover: true
     standby_warmup_interval: 20s
     standby_warmup_count: 2
     split_routes:
       - {cidr: "192.168.0.0/16", direct: true, comment: "локальная LAN напрямую"}
   vpn_panel:
     enabled: true
     always_on: true
     listen: 127.0.0.1:4288
     state_dir: /var/run/nebula-vpn-panel
     dns: ["1.1.1.1", "8.8.8.8"]
   ```

5. **Проверьте конфиг, запустите и проверьте работу exit:**
   ```sh
   sudo nebula -test -config /etc/nebula/config.yml
   sudo nebula ctl vpn-status -pretty
   sudo nebula ctl vpn-external-ip -json
   curl -s http://127.0.0.1:4280/status.json | jq '.exitNat, .exitClient'
   ```

---

## 4. Матрица верификации и отката

### Проверки здоровья и ожидаемые поля JSON

| Проверка | Точная команда | Признаки здорового состояния |
| --- | --- | --- |
| Предпроверка конфига | `sudo nebula -test -config /etc/nebula/config.yml` | Код выхода `0`, без ошибок валидации. |
| Статус узла и аплинков | `curl -fsS http://127.0.0.1:4280/status.json` | `uplinks[]` привязаны, `peers[]` показывают `path: "direct"` (или ожидаемый relay), низкий `lossPct`, поля `exitNat.enabled: true` / `exitClient.activeExit`. |
| Матрица связей mesh | `curl -fsS http://127.0.0.1:4280/map.json` | Целевые пиры присутствуют в графе и `detours`. |
| 32 КБ anti-DPI проба | `curl -fsS -X POST http://127.0.0.1:4280/bulk-test` | Для активных пиров **`bulk: "ok"`** (`>= 26/30` пакетов; `"cut"` или `"fail"` означает DPI-срез или MTU blackhole). |
| Флот Control Plane | `curl -fsS -H "X-Dabula-Admin-Token: <tok>" http://10.100.0.1:4299/api/cp/fleet` | Целевой `rev` совпадает с версией топологии, **`online: true`**, `rollback_reason: ""`. |
| Однопоточный TCP (BBR) | `iperf3 -c 10.100.0.12 -t 10 -C bbr` | Приближается к `-P 5` / пропускной способности UDP (если CUBIC без `-C bbr` в 5 раз медленнее — включите `fq` + `bbr`). |
| Запас UDP в туннеле | `iperf3 -c 10.100.0.12 -u -b 100M -l 1200 -t 10` | `< 0.5%` потерь пакетов и отсутствие сбоев фрагментации MTU. |

### Откат и аварийное восстановление

| Сценарий сбоя | Механизм восстановления / Точная команда |
| --- | --- |
| Выкачена ошибочная ревизия топологии Control Plane | `curl -fsS -X POST -H "X-Dabula-Admin-Token: <tok>" http://10.100.0.1:4299/api/cp/rollback/<rev>` (повторно валидирует и делает прошлую `rev` текущей головой). |
| Управляемый узел потерял связь с CP или упал после структурного обновления | **Автоматический 45s Dead Man's Switch:** `sync_agent` создаёт `<state_dir>/pending_rollback.json` (`0600`) на время `rollback_timeout` (`45s`). По таймауту или при перезапуске после падения (Docker/systemd/launchd) `nebula` восстанавливает `<state_dir>/last_known_good.yml` и записывает `failed_rev`. |
| macOS остался с активным PF killswitch / DNS после `SIGKILL` | Запустите `nebula` штатно (автовосстановление при `always_on: false`) либо сбросьте вручную при остановленном демоне: **`sudo nebula -vpn-restore -config /etc/nebula/config.yml`**. |
