# Встроенный Egress Proxy (`egress_proxy`) и Proxy Router (`proxy_router`)

Dabula предоставляет два взаимодополняющих L4/L7-прокси-компонента прямо внутри бинарника `nebula`:
- **`egress_proxy` (серверная сторона):** SOCKS5 TCP CONNECT + HTTP CONNECT egress-прокси на выходных узлах, доступный строго из overlay-сети.
- **`proxy_router` (клиентская сторона):** локальный мультипуловый маршрутизатор по доменным суффиксам, распределяющий трафик хоста и контейнеров по пулам `egress_proxy` без внешних прокси-демонов (`3proxy`, `gost`, `xray` и т. д.).

---

## 1. Встроенный Egress Proxy (`egress_proxy:`)

`egress_proxy` поддерживает и **SOCKS5 TCP CONNECT** (RFC 1928, без аутентификации), и **HTTP CONNECT** (RFC 9110) на **одном и том же TCP-порту**, автоматически определяя протокол по первому байту (`0x05` для SOCKS5, иначе HTTP).

В отличие от L3 `exit_nat`, `egress_proxy` **не требует** `unsafe_networks` в сертификате, `tun.unsafe_routes`, форвардинга или NAT в ядре хоста. Авторизованные пиры подключаются напрямую к overlay IP и порту выходного узла через шифрованный туннель Nebula.

### Гарантии безопасности

1. **Привязка строго к overlay-адресу:** `egress_proxy.listen` проверяется при запуске и **обязан** совпадать с одним из собственных overlay VPN IP этого узла из его сертификата Nebula. Wildcard-адреса (`0.0.0.0`, `::`, `:port`), имена хостов и не-overlay WAN/LAN IP отклоняются.
2. **Контроль файрволом Nebula:** стандартные правила `firewall.inbound` на выходном узле определяют, какие пиры или группы могут подключаться к TCP-порту прокси.
3. **Двойная проверка против SSRF и DNS-rebinding:**
   - Доменные имена разрешаются на выходном узле (`LookupNetIP`, ограничено `dial_timeout`), и каждый полученный IP проверяется по `allow_cidrs`, `deny_cidrs` и безусловным запретам.
   - Если все разрешённые IP запрещены, соединение отклоняется (`0x02 Connection not allowed by ruleset` для SOCKS5, `403 Forbidden` для HTTP CONNECT), а счётчик `egress_proxy.denied` увеличивается.
   - Точно та же проверка IP-политики выполняется повторно внутри `net.Dialer.Control` непосредственно перед `connect(2)` (одновременно с установкой Linux `SO_MARK`), предотвращая TOCTOU-обход через DNS-rebinding.
   - Loopback (`127.0.0.0/8`, `::1/128`), unspecified (`0.0.0.0/8`, `::/128`), мультикаст (`224.0.0.0/4`, `ff00::/8`), ограниченный широковещательный IPv4 (`255.255.255.255/32`) и собственные overlay-сети узла **запрещены всегда безусловно**, даже при `deny_cidrs: []`.
4. **Только TCP CONNECT:** команды SOCKS5 `BIND` и `UDP ASSOCIATE` отклоняются с кодом `0x07 Command not supported`; HTTP-методы, отличные от `CONNECT`, отклоняются с `405 Method Not Allowed`.

### Справочник конфигурации (`egress_proxy:`)

```yaml
egress_proxy:
  # Только при старте (при изменении требуется перезапуск). По умолчанию: false.
  enabled: true

  # Только при старте. Обязателен при enabled: true. Должен быть привязан строго
  # к одному из собственных overlay VPN IP из сертификата узла (не 0.0.0.0 и не ::).
  listen: "10.100.0.1:4289"

  # Переключатели протоколов (горячая перезагрузка). Хотя бы один должен быть true.
  allow_socks5: true
  allow_http_connect: true

  # Опциональный белый список назначений (горячая перезагрузка). Пустой список = разрешено всё, что не запрещено.
  allow_cidrs: []

  # Чёрный список назначений (горячая перезагрузка). Если не задан, по умолчанию блокирует
  # RFC1918, CGNAT, link-local и ULA (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
  # 169.254.0.0/16, 100.64.0.0/10, fc00::/7, fe80::/10).
  # Задайте явно [], чтобы разрешить цели в RFC1918 LAN за выходным узлом
  # (loopback, unspecified, мультикаст и собственные overlay-сети остаются запрещёнными).
  #deny_cidrs: []

  # Linux SO_MARK на исходящих TCP-сокетах (десятичное или 0x hex).
  # Горячая перезагрузка. Предупреждение + no-op вне Linux.
  mark: 0

  # Лимит параллельных соединений и таймауты (все поддерживают горячую перезагрузку).
  max_conns: 4096
  dial_timeout: 10s
  idle_timeout: 5m
```

Сочетайте с явным правилом `firewall.inbound` на выходном узле:

```yaml
firewall:
  inbound:
    - port: 4289
      proto: tcp
      group: proxy-clients
```

### Наблюдаемость (`egress_proxy`)

- **`/status.json`:** публикует объект `egressProxy` с полями `enabled`, `listen`, `allowSocks5`, `allowHttpConnect`, `activeConns`, `totalConns`, `socks5Conns`, `httpConnectConns`, `denied`, `rejected`, `dialErrors` и `protocolErrors`.
- **Метрики (`go-metrics` / Prometheus):**
  - `egress_proxy.conns.active` (gauge)
  - `egress_proxy.conns.total` (counter)
  - `egress_proxy.conns.socks5` (counter)
  - `egress_proxy.conns.http_connect` (counter)
  - `egress_proxy.denied` (counter)
  - `egress_proxy.rejected` (counter)
  - `egress_proxy.dial_errors` (counter)
  - `egress_proxy.protocol_errors` (counter)

---

## 2. Встроенный клиентский Proxy Router (`proxy_router:`)

`proxy_router` встраивает локальный SOCKS5 TCP CONNECT + HTTP CONNECT маршрутизатор прямо в Nebula, чтобы процессы хоста и Docker-контейнеры могли направлять исходящий TCP-трафик через удалённые пулы `egress_proxy` — либо через отдельные локальные порты на пул, либо по правилам доменных суффиксов — без сторонних прокси-процессов.

Каждый слушатель автоматически распознаёт **SOCKS5 TCP CONNECT** (`0x05`) и **HTTP CONNECT** на одном порту и передаёт доменные запросы удалённым апстримам `egress_proxy` с использованием SOCKS5 `ATYP 0x03`, чтобы DNS всегда разрешался на стороне выходного узла.

### Маршрутизация, локальное замыкание (self-pool short-circuit) и фейловер

1. **Приватная/локальная привязка слушателей:** адрес каждого элемента `listeners[].listen` проверяется при старте и **должен** указывать на loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), ULA (`fc00::/7`) или один из собственных overlay VPN IP этого узла. Wildcard (`0.0.0.0`, `::`), публичные IP, порт `0` и дублирующиеся адреса прослушивания отклоняются.
2. **Правила по доменам, CIDR и `route_sets`:** правила слушателя проверяются в порядке объявления:
   - **Доменные суффиксы (`domains`):** сопоставляются без учёта регистра (с отбрасыванием завершающей точки, строго по границе DNS-метки: `"example.org"` совпадает с `"example.org"` и `"api.example.org"`, но никогда с `"badexample.org"`).
   - **IP / GeoIP-правила (`cidrs` / `route_sets`):** проверяют литеральные IP либо — при `match_resolved_ip: true` (по умолчанию `false`) — выполняют ленивый локальный DNS-запрос (в пределах `dial_timeout`) и закрепляют разрешённый IP за победившим правилом, чтобы подключение не переразрешалось на другой IP. Нельзя комбинировать `domains` с `cidrs`, `route_sets` или `match_resolved_ip`.
   - **Откат по умолчанию и `pending_sync`:** несовпавшие цели переходят к `default_pool` или `default_action` (`"direct"` или `"deny"`, по умолчанию `"deny"`, если не задано ни то, ни другое; задание обоих одновременно отклоняется). Если хотя бы один обязательный (`optional: false`) `route_set` ещё не загружен, `proxy_router` работает fail-closed (`pending_sync: true`), не пропуская трафик в обход незагруженных фильтров.
3. **Автоматическое локальное замыкание (self-pool short-circuit):** если запрос попадает в пул, содержащий хотя бы один собственный overlay VPN IP этого узла (например, контейнер на `ru-msk-1` обращается к пулу `ru`), `proxy_router` немедленно замыкает маршрут напрямую (**`direct`** локальный выход) без петли через Nebula, соблюдая `allow_cidrs`, `deny_cidrs`, безусловные SSRF-запреты, `net.Dialer.Control` и `mark`.
4. **Выбор по живому здоровью пиров и фейловер:** удалённые апстримы пула ранжируются по живому состоянию пиров Nebula (`HostMap`, RTT/потери `path_probe`, состояние `bulk_probe`): сначала пробуются здоровые апстримы не в `failure_cooldown`, упорядоченные по `RTTMs` (`strategy: lowest_rtt`, по умолчанию) или по порядку в конфиге (`strategy: ordered`), а нездоровые или остывающие апстримы остаются последним резервом. При ошибке TCP-соединения с апстримом, сбое рукопожатия/протокола SOCKS5, таймауте или сетевой ошибке/перегрузке апстрима (но никогда при явном запрете политики `0x02`) отказавший апстрим уходит в `failure_cooldown`, и `proxy_router` сразу переключается на следующего кандидата (до 3 попыток в пределах `dial_timeout`).
5. **Прогрев резервных туннелей:** при `warm_standby: true` (по умолчанию) на любом удалённом пуле фоновая горутина периодически прогревает до 2 резервных пир-туннелей на пул, чтобы фейловер проходил без задержки рукопожатия.
6. **Горячая перезагрузка по SIGHUP:** `pools`, `route_sets`, `listeners[].rules`/`default_pool`/`default_action`, `allow_cidrs`, `deny_cidrs`, `mark`, `max_conns`, `dial_timeout`, `idle_timeout` и `failure_cooldown` перезагружаются атомарно без разрыва активных туннелей. Изменение `proxy_router.enabled` либо добавление/удаление/смена адресов `listeners[].listen` требуют перезапуска.

### Пример конфигурации для мультирегионального флота

```yaml
proxy_router:
  # Только при старте. По умолчанию: false.
  enabled: true

  # Политика прямого пути и лимиты параллельности (все поддерживают горячую перезагрузку).
  # Те же SSRF-запреты по умолчанию, что у egress_proxy, если deny_cidrs не задан.
  #deny_cidrs: []
  mark: 0
  max_conns: 4096
  dial_timeout: 10s
  idle_timeout: 5m
  failure_cooldown: 15s

  # Перезагружаемые на лету пулы апстримов egress_proxy.
  pools:
    fi:
      strategy: lowest_rtt
      warm_standby: true
      upstreams:
        - "10.100.0.1:4289" # eu-fi-1
        - "10.100.0.2:4289" # eu-fi-2
    de:
      strategy: lowest_rtt
      warm_standby: true
      upstreams:
        - "10.100.0.3:4289" # de-fra-1
        - "10.100.0.4:4289" # de-fra-2
    ru:
      strategy: ordered
      warm_standby: true
      upstreams:
        - "10.100.0.5:4289" # ru-msk-1
        - "10.100.0.6:4289" # ru-msk-2

  # Перезагружаемые на лету наборы маршрутов (CIDR или GeoIP MMDB через path: или asset:).
  route_sets:
    geo-ru:
      type: mmdb
      asset: country-mmdb
      countries: ["RU"]
      optional: false
    corp-cidrs:
      type: cidr
      path: /etc/nebula/corp.lst
      watch_interval: 1m
      bounds:
        min_prefixes: 1
        max_prefixes: 100000

  # Адреса слушателей задаются при старте; правила и действия по умолчанию перезагружаются на лету.
  listeners:
    # Умный доменный + IP/GeoIP слушатель для приложений/контейнеров на локальном Docker-мосте:
    - listen: "172.18.0.1:4290"
      default_action: deny
      rules:
        - action: direct
          route_sets: ["geo-ru"]
          match_resolved_ip: true   # ленивый DNS + закрепление IP; по умолчанию false
        - pool: ru
          domains: ["local-service.example.ru", "portal.example.ru"]
        - pool: de
          domains: ["eu-api.example.de"]
        - pool: fi
          domains: ["global.example.com"]

    # Выделенные локальные порты на каждый пул:
    - listen: "172.18.0.1:4291"
      default_pool: fi
    - listen: "172.18.0.1:4292"
      default_pool: de
    - listen: "172.18.0.1:4293"
      default_pool: ru
```

### Интеграция с Control Plane (`proxy_routers` в `topology.yaml`)

При декларативном управлении флотом через `control_plane` опишите переиспользуемые шаблоны в секции `proxy_routers:` файла `topology.yaml` и привяжите их к профилям или узлам через `proxy_router: <name>` (с опциональным `proxy_router_override:`):
- Пулы могут перечислять явные `upstreams` (`["10.100.0.1:4289"]`) либо разрешаться динамически по узлам топологии, совпадающим по `dc`, `node_groups` и `port` (по умолчанию используется активный порт `egress_proxy` каждого подходящего узла).
- Перекомпиляция `topology.yaml` автоматически обновляет состав пулов на всех узлах и раскатывает горячие обновления через `sync_agent` без перезапуска туннелей.

### Наблюдаемость (`proxy_router`)

- **`/status.json`:** публикует объект `proxyRouter` с полями `enabled`, `listeners`, `pools` (включая `selfLocal` на пул и `healthy`, `hasTunnel`, `inCooldown`, `rttMs`, `lossPct`, `bulkState` по каждому апстриму), `activeConns`, `totalConns`, `socks5Conns`, `httpConnectConns`, `directConns`, `poolConns`, `selfShortCircuits`, `failovers`, `denied`, `rejected`, `dialErrors`, `protocolErrors`, `pending_sync` и `blocking_route_sets`.
- **Метрики (`go-metrics` / Prometheus):**
  - `proxy_router.conns.active` (gauge)
  - `proxy_router.conns.total` (counter)
  - `proxy_router.conns.socks5` (counter)
  - `proxy_router.conns.http_connect` (counter)
  - `proxy_router.conns.direct` (counter)
  - `proxy_router.conns.pool` (counter)
  - `proxy_router.conns.self_short_circuit` (counter)
  - `proxy_router.failovers` (counter)
  - `proxy_router.denied` (counter)
  - `proxy_router.rejected` (counter)
  - `proxy_router.dial_errors` (counter)
  - `proxy_router.protocol_errors` (counter)
