# Руководство по конструкторам конфигураций

В Dabula встроены **два взаимодополняющих визуальных конструктора**:

1. **Часть A — Встроенный 4-вкладочный Web Constructor в Control Plane (`control_plane`):** Живой оркестратор флота внутри самого бинарника `nebula`, компилирующий `topology.yaml` (`defaults -> profiles -> nodes`) с реальной валидацией конфигов, структурным YAML diff, атомарным откатом ревизий, статусом узлов и bootstrap-установкой в 1 команду.
2. **Часть B — Автономный интерактивный конструктор конфигов (`docs/constructor/index.html`):** Полностью клиентский инструмент без бэкенда (доступен онлайн на [GitHub Pages](https://nikgrebnev.github.io/dabula/constructor/) или локально офлайн) для генерации `config.yml`, `topology.yaml`, PKI-команд и скриптов Linux BBR/Multi-WAN.

> **Переключатель языка EN / RU:** Во всех встроенных веб-интерфейсах Dabula (`Control Plane`, `vpn_panel`, `/map`, `/status`), а также в автономном конструкторе в шапке доступен переключатель **EN / RU** (также работает параметр `?lang=ru|en`, выбор сохраняется в `localStorage`).

---

## Часть A: Встроенный 4-вкладочный Web Constructor в Control Plane

### Включение и защита интерфейса Control Plane

Включите блок `control_plane:` на маяке или управляющем узле (см. [`examples/scenarios/09-control-plane-cluster/cp-node.yml`](../../examples/scenarios/09-control-plane-cluster/cp-node.yml)):

```yaml
control_plane:
  enabled: true
  listen: "127.0.0.1:4299"          # Loopback или mesh IP (например, 10.100.0.1:4299)
  bootstrap_listen: "0.0.0.0:4300"  # Опциональный изолированный контур регистрации
  public_base_url: "https://cp.example.com"
  topology_path: "/etc/dabula/topology.yaml"
  signing_key_path: "/etc/dabula/cp-ed25519.key"
  # Опциональный Sub-CA (ключ корневого CA остаётся полностью офлайн):
  ca_cert: "/etc/nebula/subca.crt"
  ca_key: "/etc/nebula/subca.key"
  root_ca_cert: "/etc/nebula/ca.crt"
```

Защитные ограничения, включаемые автоматически:

- **Изоляция loopback / mesh:** `control_plane.listen` отклоняет не-loopback и не-mesh адреса, если явно не указано `allow_non_loopback_admin: true`. Никогда не открывайте `control_plane.listen` в публичный интернет; используйте SSH-туннель (`ssh -L 4299:127.0.0.1:4299 eu-fi-1`) или обращайтесь по mesh-сети (`http://10.100.0.1:4299/`).
- **Аутентификация администратора (`X-Dabula-Admin-Token`):** Все операции чтения и записи `/api/cp/*` требуют заголовок `X-Dabula-Admin-Token` (если `admin_token` не задан, при первом запуске автоматически генерируется случайный 32-байтный hex-секрет и выводится/сохраняется безопасным образом).
- **Проверка Origin:** Изменяющие состояние админ-запросы сверяют заголовок `Origin` с `Host`.
- **Разделение контуров:** Публичный слушатель регистрации (`bootstrap_listen`) отдаёт только `/bootstrap/*` и защищённый одноразовыми SHA-256 токенами `POST /api/cp/enroll` — без доступа к Admin API или Topology API.

---

### Обзор 4 вкладок

#### Вкладка 1 — `1. Topology & Fleet`

Отображает состояние всего флота на одном экране: CIDR сети, активную ревизию (`rev`), публичный Ed25519-ключ Control Plane, статус online/sync каждого управляемого узла, применённую ревизию, срок действия сертификата, кнопку **Force Rotate** (немедленная ротация сертификата внутри mesh) и генератор **Bootstrap Tokens**.

![Вкладка Control Plane 1 — Topology & Fleet](../assets/cp-topology-fleet-ru.png)

**Сценарий выдачи одноразового Bootstrap-токена:**
1. Нажмите **Create Bootstrap Token** для целевого узла (например, `laptop-alice`).
2. Скопируйте сгенерированную одноразовую команду и выполните её на целевой машине:
   ```sh
   curl -fsSL 'https://cp.example.com/bootstrap/install.sh' | sudo sh -s -- --token '<one-time-token>'
   ```
3. Скрипт проверяет `SHA256SUMS` бинарника, локально генерирует приватный ключ через `nebula -keygen`, отправляет только публичный ключ на `POST /api/cp/enroll`, атомарно применяет подписанный бандл командой `nebula -enroll-apply - -config-dir /etc/nebula` и устанавливает сервис `systemd`/`launchd`.

#### Вкладка 2 — `2. Nodes & Profiles`

Визуальный редактор **трёхуровневой модели наследования** (`defaults -> profiles -> nodes`):

```
defaults (общие параметры сети: listen, timers, mesh_dns, logging)
  └─▶ profiles (шаблоны ролей: workstation, exit-gateway, relay, multi-wan)
        └─▶ nodes (индивидуальные vpn_ip, public_endpoints, uplinks, переопределения)
```

Выбрав любой узел, можно отредактировать его роль, группы, `public_endpoints`, `uplinks`, `nodirect_cidrs`, `exit_nat`, `exit_client`, `vpn_panel` или `proxy_router` и сразу просмотреть **скомпилированный `config.yaml` узла** (`GET /api/cp/nodes/{id}/compile`) ещё до сохранения.

![Вкладка Control Plane 2 — Nodes & Profiles](../assets/cp-nodes-profiles.png)

#### Вкладка 3 — `3. Groups, Domains & Policies`

Декларативное управление общими блоками флота, на которые ссылаются профили и узлы:

- **Exit-группы (`exit_groups`):** Именованные упорядоченные списки failover (например, `eu-exits: [de-fra-1, eu-fi-1]`), используемые в `exit_client.exit_group` и `domain_routes`.
- **Доменные маршруты (`domain_routes`):** Правила Split-DNS, сопоставляющие суффиксы с маской (например, `*.internal.example.com -> direct`, `*.egress.example.com -> exit_group: eu-exits`) в `mesh_dns` и `exit_client`.
- **Политики файрвола (`firewall_policies`):** Переиспользуемые наборы правил inbound/outbound с поддержкой `exit_nat_only: true`, `local_cidr`, `group`/`groups` и `ca_name`.
- **Сетевая изоляция:** `isolated_exit_cidrs`, `isolated_exit_allowed_targets` и `revoked_fingerprints`.

![Вкладка Control Plane 3 — Groups, Domains & Policies](../assets/cp-policies-domains.png)

#### Вкладка 4 — `4. Raw YAML, Diff & History`

Полнотекстовый редактор `topology.yaml` с тремя встроенными уровнями защиты:

1. **Предварительная валидация (`POST /api/cp/topology/validate`):** Компилирует конфиг для каждого узла флота и прогоняет проверку `nebula -test` по всем сгенерированным YAML-файлам до записи на диск.
2. **Структурный Diff:** Показывает точные изменения по каждому узлу и общим секциям до подтверждения.
3. **Атомарная история и откат в 1 клик:** Каждый `PUT /api/cp/topology` атомарно увеличивает `rev` и сохраняет снимок `history/rev-NNNN.yaml`. Любую предыдущую ревизию можно просмотреть или восстановить в один клик (`POST /api/cp/rollback/{rev}`), причём выкатка на узлы защищена 45-секундным Dead Man's Switch.

![Вкладка Control Plane 4 — Raw YAML, Diff & History](../assets/cp-yaml-diff-history.png)

---

## Часть B: Автономный интерактивный конструктор конфигов

Если вы разворачиваете новую сеть без запущенного Control Plane или готовите разовые конфиги узлов офлайн, используйте автономный браузерный конструктор:

- **Онлайн (GitHub Pages):** `https://nikgrebnev.github.io/dabula/constructor/`
- **Офлайн / локально:** Откройте [`docs/constructor/index.html`](../constructor/index.html) напрямую в любом современном браузере (`file://` или `python3 -m http.server` внутри `docs/`). Всё выполняется на 100% на стороне клиента без внешних API-запросов.

![Автономный интерактивный конструктор конфигов на русском языке](../assets/constructor-ru.png)

### Возможности автономного конструктора

1. **Быстрый старт из пресетов:** Выберите готовый шаблон (минимальный межрегиональный mesh, анти-DPI 3-портовый mesh, Dual-WAN Linux-шлюз, Exit VPN + изолированный пул, macOS `vpn_panel`, гибридный PQC mesh) и подставьте свои IP, домены и порты.
2. **Проверка инвариантов в реальном времени:** Ловит некорректные сочетания до копирования — например, `listen.uplinks` при `routines > 1`, `uplinks[0].port: 0` на маяке, не-loopback адрес в `vpn_panel.listen` или `exit_nat_only` без `exit_nat`.
3. **Экспорт полного комплекта для развёртывания:**
   - Готовые **`config.yml`** для каждого узла под `nebula -test -config ...`
   - Полный **`topology.yaml`** для последующего перехода во встроенный Control Plane
   - Точные команды PKI **`nebula-cert`** (`ca`, `sign`, `sign-subca`, гибридные PQC-кривые)
   - Вспомогательные скрипты Linux **BBR + `fq` sysctl** и **Dual-WAN `ip rule` / `ip route`**
