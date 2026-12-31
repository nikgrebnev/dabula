# Полный справочник конфигурации

Этот справочник охватывает каждую секцию и ключ верхнего уровня YAML, поддерживаемые Dabula (`nebula`), включая возможность горячей перезагрузки по `SIGHUP` / `nebula ctl reload` и строгие ограничения валидации.

> **Условные обозначения:** **Горячая перезагрузка = Да** применяется на лету через `SIGHUP` / `nebula ctl reload` / `sync_agent` без разрыва туннелей. **Горячая перезагрузка = Рестарт** выставляет `RestartRequired` и требует перезапуска процесса `nebula`.

---

## 1. `pki:`

```yaml
pki:
  ca: /etc/nebula/ca.crt
  cert: /etc/nebula/host.crt
  key: /etc/nebula/host.key
  issuer_cert: /etc/nebula/subca.crt
  disconnect_invalid: true
  initiating_version: 2
  blocklist:
    - c99d4e650533b92061b09918e838a5a0a6aaee21eed1d12fd937682865936c72
```

| Ключ | По умолчанию | Горячая перезагрузка | Примечания и ограничения |
| --- | --- | --- | --- |
| `ca` | — | Да | Путь к файлу или inline PEM доверенных корневых CA. |
| `cert` | — | Да | Путь к файлу или inline PEM сертификата этого узла. |
| `key` | — | Да | Путь к файлу или inline PEM закрытого ключа этого узла. |
| `issuer_cert` | `""` | Да | Опциональный сертификат Sub-CA (путь или inline PEM), передаваемый вместе с `cert` для проверки 2-уровневых цепочек по `ca`. |
| `blocklist` | `[]` | Да | Hex-отпечатки сертификатов (из `nebula-cert print`), отклоняемые при рукопожатии; невалидный hex проваливает старт/перезагрузку. |
| `disconnect_invalid` | `false` | Да | Разрывает активные туннели, если сертификат пира истёк или попал в `blocklist`. |
| `initiating_version` | `1` | Да | Версия сертификата (`1` или `2`), используемая при наличии одновременно v1 и v2 сертификатов. |

---

## 2. `static_host_map:` и `static_map:`

```yaml
static_host_map:
  "10.100.0.1": ["198.51.100.10:4242"]
static_map:
  cadence: 30s
  network: ip4
  lookup_timeout: 5s
```

| Ключ | По умолчанию | Горячая перезагрузка | Примечания и ограничения |
| --- | --- | --- | --- |
| `static_host_map` | `{}` | Да | Отображение `<nebula_ip>: ["<host_or_ip>:<port>", ...]`. |
| `static_map.cadence` | `30s` | Рестарт | Интервал повторного DNS-запроса для доменных имён в `static_host_map`. |
| `static_map.network` | `ip4` | Рестарт | Семейство адресов (`ip4`, `ip6`, `ip`). |
| `static_map.lookup_timeout` | `5s` | Рестарт | Таймаут DNS-запроса; при ошибке сохраняются последние рабочие IP. |

---

## 3. `lighthouse:`

```yaml
lighthouse:
  am_lighthouse: false
  interval: 60
  hosts:
    - "10.100.0.1"
  serve_dns: false
  dns:
    host: 0.0.0.0
    port: 53
  roster:
    - vpn: "10.100.0.1"
      addrs: ["198.51.100.10:4242"]
  roster_group: lh
  roster_cache: /etc/nebula/lighthouses.json
  link_report_interval: 30s
  sync_with: ["10.100.0.2"]
  map_push_interval: 5m
  serve_allow_list:
    "0.0.0.0/0": true
```

| Ключ | По умолчанию | Горячая перезагрузка | Примечания и ограничения |
| --- | --- | --- | --- |
| `am_lighthouse` | `false` | Рестарт | Включает режим сервера-маяка; при `true` список `hosts` должен быть пуст. |
| `interval` | `10` (в примере `60`) | Рестарт | Период обновлений от узла к маякам в секундах. |
| `hosts` | `[]` | Да | Overlay VPN IP маяков (на самих маяках должен быть пустым). |
| `serve_dns` | `false` | Рестарт | Опциональный DNS-респондер маяка. |
| `dns.host` / `dns.port` | `0.0.0.0` / `53` | Рестарт | Слушатель для `serve_dns`. |
| `roster` | `[]` | Да | Только для маяков: список `{vpn, addrs}`, рассылаемый в `HostUpdateNotificationAck`. |
| `roster_group` | `""` | Да | Обязательная группа сертификата для принятия выученных маяков; очистка сбрасывает выученные маяки. |
| `roster_cache` | `""` | Рестарт | Путь к атомарному JSON-кэшу выученных маяков (требует `roster_group`). |
| `link_report_interval` | `0s` | Да | Частота отправки замеров RTT/потерь `path_probe` на маяки (`0` отключает). |
| `sync_with` | `[]` | Да | Только для маяков: VPN IP других маяков для обмена строками `LinkReport`. |
| `map_push_interval` | `0s` | Да | Только для маяков: интервал повторной рассылки неизменившейся карты линков (`0` отключает; изменения пушатся в течение 1s). |
| `remote_allow_list` | `{}` | Да | Карта разрешений/запретов CIDR для прямых рукопожатий пиров. |
| `remote_allow_ranges` | `{}` | Да | Переопределения `remote_allow_list` по overlay-CIDR. |
| `serve_allow_list` | `""` | Да | Только для маяков: отдельная карта CIDR для хранения/выдачи адресов пиров (если не задана, берётся `remote_allow_list`). |
| `local_allow_list` | `{}` | Да | Фильтрует локальные интерфейсы (регулярные выражения `interfaces`) и CIDR, объявляемые маякам. |
| `advertise_addrs` | `[]` | Да | Явные записи `"ip:port"` (`port: 0` подставляет фактически занятый порт). |
| `calculated_remotes` | `{}` | Да | Детерминированные подсказки маппинга underlay IP по overlay CIDR. |

---

## 4. `listen:`, `routines:`, `punchy:`, `cipher:`, `preferred_ranges:`

| Ключ | По умолчанию | Горячая перезагрузка | Примечания и ограничения |
| --- | --- | --- | --- |
| `listen.host` | `0.0.0.0` | Рестарт | Адрес привязки (`"::"` для dual-stack); игнорируется при заданном `listen.uplinks`. |
| `listen.port` | `4242` | Рестарт | UDP-порт (`0` для эфемерного на роуминговых клиентах); игнорируется при заданном `listen.uplinks`. |
| `listen.uplinks` | `[]` | Рестарт | Список `{name, host, port, mark}` (макс. **4**). **Требует `routines: 1`**; на маяках `uplinks[0].port` обязан быть ненулевым. |
| `listen.batch` | `64` | Рестарт | Макс. число пакетов на системный вызов `recvmmsg`/`sendmmsg` (каждый слот GRO — `64 KiB`). |
| `listen.read_buffer` / `write_buffer` | По умолчанию ОС | Да | Буферы сокета (`SO_RCVBUFFORCE` / `SO_SNDBUFFORCE` на Linux; удаление оставляет прежний размер до рестарта). |
| `listen.so_mark` | `0` | Да | Linux `SO_MARK` для внешних UDP-пакетов Nebula. |
| `listen.udp_offloads` | `false` | Рестарт | Только Linux: UDP GSO/GRO на внешних UDP-сокетах. |
| `listen.send_recv_error` / `accept_recv_error` | `always` | Да | `always`, `never` или `private`. |
| `listen.windows_bypass_wdf` | `true` | Рестарт | Разрешающий фильтр Windows WFP на внешнем UDP-порту. |
| `listen.rebind_on_network_change` | `true` | Рестарт | Автоперепривязка по routing-сокету на macOS. |
| `routines` | `1` | Рестарт | Пары очередей Linux TUN/UDP (`IFF_MULTI_QUEUE` + `SO_REUSEPORT`). **Должно быть `1`** при заданном `listen.uplinks`. |
| `punchy.punch` / `respond` | `true` / `false` | Да | Периодический NAT keepalive punching и обратный punch для симметричного NAT. |
| `punchy.delay` / `respond_delay` | `1s` / `5s` | Да | Задержки перед исходящим / обратным punch. |
| `cipher` | `aes` | Рестарт | `aes` или `chachapoly`. Должен совпадать на **всех** узлах и маяках сети. |
| `preferred_ranges` | `[]` | Да | Приоритетные underlay CIDR при выборе пути. |

---

## 5. `relay:`

| Ключ | По умолчанию | Горячая перезагрузка | Примечания и ограничения |
| --- | --- | --- | --- |
| `relay.relays` | `[]` | Да | Overlay VPN IP релеев, через которые пиры могут достигать этот узел. |
| `relay.am_relay` | `false` | Рестарт | Разрешает этому узлу ретранслировать трафик между пирами. |
| `relay.low_mtu` | `false` | Да | Помечает релей как узко-MTU, чтобы автообходы `use_map` его пропускали. |
| `relay.use_relays` | `true` | Да | Разрешает инициировать и принимать релейные соединения. |
| `relay.use_map` | `false` | Да | Включает 1-прыжковые релейные обходы по карте линков с маяка. |
| `relay.chain_peers` | `[]` | Да | VPN IP пир-релеев, допущенных к 2-прыжковым цепочкам (требует взаимного `am_relay: true`). |
| `relay.use_chains` | `false` | Да | Разрешает запрашивать 2-прыжковые релейные цепочки как последний резерв. |

---

## 6. `tun:`

| Ключ | По умолчанию | Горячая перезагрузка | Примечания и ограничения |
| --- | --- | --- | --- |
| `tun.disabled` | `false` | Рестарт | Отключает создание TUN (для непривилегированных маяков). |
| `tun.dev` | Выбирается ОС | Рестарт | Имя интерфейса (`utun[0-9]+` на macOS, `tun[0-9]+` на OpenBSD/NetBSD). |
| `tun.drop_local_broadcast` / `drop_multicast` | `false` | Рестарт | Отбрасывает широковещательный / мультикаст-трафик в overlay. |
| `tun.tx_queue` | `5000` | Рестарт | Длина очереди передачи TUN. |
| `tun.mtu` | `1300` | Linux: Да / Другие ОС: Рестарт | Overlay MTU (верхний предел `8937`). |
| `tun.use_offloads` | `false` | Рестарт | Только Linux: virtio GSO/GRO + ремонт батчей `MultiCoalescer`. |
| `tun.pin_threads` | `true` | Рестарт | Только Linux: привязывает потоки чтения TUN к CPU (принудительно `false` при `routines <= 1`). |
| `tun.pin_threads_key` | `pid` | Рестарт | База смещения автопривязки: `pid` или `port`. |
| `tun.cpu_affinity` | `[]` | Рестарт | Явный список ID CPU по числу `routines` (должен входить в разрешённый cpuset). |
| `tun.routes` | `[]` | Да | Переопределения overlay `mtu` по CIDR (`{mtu, route}`). |
| `tun.unsafe_routes` | `[]` | Да | `{route, via, mtu, metric, install}` (взвешенный ECMP поддерживается на Linux). |
| `tun.network_category` | `private` | Рестарт | Категория интерфейса Windows (`private`, `public`, `domain`, `unset`). |
| `tun.windows_bypass_wdf` | `true` | Рестарт | Разрешающий фильтр Windows WFP на LUID TUN-адаптера. |
| `tun.use_system_route_table` / `_buffer_size` | `false` / `0` | Рестарт | Интеграция с системной таблицей маршрутизации Linux. |

---

## 7. `handshakes:`, `tunnels:`, `timers:`

| Ключ | По умолчанию | Горячая перезагрузка | Примечания и ограничения |
| --- | --- | --- | --- |
| `handshakes.try_interval` | `100ms` | Рестарт | Базовый интервал линейного backoff между попытками рукопожатия. |
| `handshakes.retries` | `10` (в примере `20`) | Рестарт | Максимальное число повторов. |
| `handshakes.query_buffer` / `trigger_buffer` | `1024` / `64` | Рестарт | Размеры каналов для запросов к маякам и триггеров рукопожатий. |
| `handshakes.cached_packets` | `100` | Рестарт | Буфер исходящих пакетов на ожидающий туннель (`<= 0` сбрасывается к `100`). |
| `handshakes.repair_delay` | `try_interval / 10` (`10ms`) | Да | Задержка перед отправкой ремонтных символов Рида — Соломона. |
| `handshakes.max_pending_responders` | `1024` | Рестарт | Лимит одновременных входящих KEM-рукопожатий в ожидании `msg3`. |
| `handshakes.max_responders_per_peer` | `8` | Рестарт | Лимит на одного проверенного пира для входящих KEM-рукопожатий в ожидании `msg3`. |
| `tunnels.drop_inactive` / `inactivity_timeout` | `false` / `10m` | Да | Закрывает неактивные туннели после `inactivity_timeout`. |
| `timers.connection_alive_interval` | `5` (сек) | Да | Частота проверки keepalive в секундах. |
| `timers.pending_deletion_interval` | `10` (сек) | Да | Ожидание перед удалением не отвечающего туннеля. |
| `timers.rehandshake_interval` | `0s` | Да | Строка длительности Go; периодическое перерукопожатие инициирует только меньший VPN IP. |
| `timers.path_probe_interval` | `0s` | Да | Периодичность активного зондирования прямого + релейных плеч. |
| `timers.path_probe_margin` | `10ms` | Да | Минимальный выигрыш по RTT перед переключением плеча. |
| `timers.path_probe_spread` | `0` | Да | Процентный допуск для хеш-распределения по близким по скорости релеям. |
| `timers.relay_direct_retry_interval` | `3m` (если path probe включён) | Да | Базовый backoff для возврата прямого пути через `"PNCH"` (`0s` отключает; игнорируется при `rehandshake_interval > 0`). |
| `timers.bulk_probe_interval` | `5m` (если path probe включён) | Да | Интервал разнесённой 32-КБ проверки пропускной способности (`0s` отключает). |
| `timers.bulk_probe_gate` | `false` | Да | Исключает плечи `cut`/`fail` и удерживает переход на прямой путь до прохождения bulk-пробы. |

---

## 8. `local_api:`, `sshd:`, `status:`, `logging:`, `stats:`, `dns:`, `mesh_dns:`

| Ключ | По умолчанию | Горячая перезагрузка | Примечания и ограничения |
| --- | --- | --- | --- |
| `local_api.control.{enabled,socket,group}` | `true`, `/var/run/nebula/ctl.sock` | `enabled`: Да / socket,group: Рестарт (на Windows добавление group требует рестарта) | Управляющий сокет для `nebula ctl`. |
| `local_api.info.{enabled,socket,group,socket_mode}` | `false`, `/var/run/nebula/info.sock`, `"0600"` | Socket/mode: Рестарт | Unix-сокет / named pipe только для чтения `/v1/identity`. |
| `sshd.{enabled,listen,host_key,authorized_users,trusted_cas}` | `false` | Рестарт (`listen` не может использовать порт `22`) | Встроенная отладочная SSH-консоль. |
| `status.listen` | `""` | Рестарт | HTTP-диагностика (`/status`, `/status.json`, `/map`, `/map.json`, `/bulk-test`). Привязывайте к loopback или overlay IP. |
| `logging.{level,format,disable_timestamp}` | `info`, `text`, `false` | Да | Уровни: `trace`, `debug`, `info`, `warn`, `error`; форматы: `text`, `json`. |
| `stats.{type,listen,path,namespace,subsystem,interval,host,protocol,prefix}` | выключено | Да (кроме `message_metrics` / `lighthouse_metrics`: Рестарт) | `type: prometheus` или `type: graphite`. |
| `dns.{enabled,nameservers,match_domains,search_domains,identity}` | `false` | Рестарт | Настройка системного резолвера ОС (с правами администратора на macOS/Windows). |
| `mesh_dns.{enabled,listen,domain,upstreams,hosts,exit_groups,domain_routes,min_ttl,max_ttl,host_ttl}` | `false`, `127.0.0.1:5353`, `mesh`, `["1.1.1.1:53","8.8.8.8:53"]`, `60s`, `1h`, `30s` | Да (в рантайме через `ReloadConfig` / `sync_agent`; изменения `listen`/`enabled` применяются при рестарте или перезагрузке в зависимости от обвязки рантайма) | Встроенный `miekg/dns` split-DNS; никогда не правит `/etc/resolv.conf`. |

---

## 9. Расширения Exit, Proxy, Panel, Control Plane и Firewall

| Секция | Ключи, требующие рестарта | Ключи с горячей перезагрузкой | Жёсткие ограничения валидации |
| --- | --- | --- | --- |
| `exit_nat` | `enabled` | `mtu`, `mark`, `allow_cidrs`, `deny_cidrs`, `max_tcp_conns`, `max_udp_sessions`, `tcp_dial_timeout`, `tcp_idle_timeout`, `udp_idle_timeout`, `icmp_enabled` | Эффективный MTU не ниже `576` (IPv4) / `1280` (IPv6); loopback/unspecified/мультикаст/собственный overlay всегда запрещены. |
| `exit_client` | `direct_mode` (`userspace`\|`os`) | `default_enabled`, `default_action` (`exit`\|`direct`\|`drop`), `exits`, `exit_groups`, `pin_manual_exit`, `auto_failover`, `auto_failback`, `failover_interval`, `failover_threshold`, `standby_warmup_interval`, `standby_warmup_count`, `split_routes`, `route_sets` | `default_enabled` и `default_action` взаимоисключающи; `standby_warmup_count` по умолчанию `2`, макс. `3`; `split_routes[]` требует `cidr` + (`direct: true` ИЛИ `via`); `route_sets[]` требует `name`, `type` (`cidr`\|`mmdb`), `path` XOR `asset`, `action` (`via`\|`direct`\|`drop`). |
| `isolated_exit_cidrs` / `isolated_exit_allowed_targets` | — (все с горячей перезагрузкой) | Оба списка | Валидные CIDR-префиксы (`isolated_exit_cidrs`) / IP или CIDR (`allowed_targets`); IPv4-mapped IPv6 отклоняются. |
| `egress_proxy` | `enabled`, `listen` | `allow_socks5`, `allow_http_connect`, `allow_cidrs`, `deny_cidrs`, `mark`, `max_conns`, `dial_timeout`, `idle_timeout` | `listen` **должен** быть одним из собственных overlay-IP сертификата узла; хотя бы один переключатель протокола должен быть `true`. |
| `proxy_router` | `enabled`, `listeners[].listen` | `pools`, `route_sets`, `listeners[].{rules,default_pool,default_action}`, `allow_cidrs`, `deny_cidrs`, `mark`, `max_conns`, `dial_timeout`, `idle_timeout`, `failure_cooldown` | `listeners[].listen` должен быть loopback, RFC1918, ULA или собственным overlay IP (без `0.0.0.0`/порта `0`/дублей); нельзя задать одновременно `default_pool` и `default_action`; `domains` в правиле несовместим с `cidrs`/`route_sets`/`match_resolved_ip`. |
| `vpn_panel` | `enabled`, `listen`, `state_dir` | `always_on`, `dns`, `bypass_cidrs` | `listen` **должен** разрешаться строго в loopback (`127.0.0.0/8`, `::1` или loopback `localhost`). |
| `phone_vpn` | `enabled`, `state_file` | `pool_cidr`, `default_ttl`, `admin_groups`, `exits`, `issuer_cert`, `issuer_key`, `root_ca_cert`, `peer_ca_cert` | `pool_cidr` должен быть `<= /30` (IPv4) или `<= /126` (IPv6), никогда `/0`; `default_ttl > 0`. |
| `control_plane` | Все (`enabled`, `listen`, `bootstrap_listen`, `public_base_url`, `topology_path`, `signing_key_path`, `admin_token`, `allow_non_loopback_admin`, `releases_dir`, `upstream_releases_url`, `ca_cert`, `ca_key`, `root_ca_cert`) | — | `listen` должен быть loopback или внутри mesh CIDR, если не задано `allow_non_loopback_admin: true`; `public_base_url` требует `bootstrap_listen`; `ca_cert` и `ca_key` должны идти парой; `root_ca_cert` требует оба. |
| `sync_agent` | Все (`enabled`, `control_plane_url`, `network_id`, `node_id`, `control_plane_public_key`, `config_path`, `state_dir`, `poll_interval`, `rollback_timeout`, `auto_apply`, `auto_renew`, `renew_before`, `renew_check_interval`) | — | `control_plane_url` должен быть `http`/`https`; `control_plane_public_key` — валидный ключ Ed25519; `poll_interval > 0`; `rollback_timeout > 0`; при `auto_renew: true` требуются `renew_before > 0` и `renew_check_interval > 0`. |
| `firewall` | `conntrack.*` (пример по умолчанию: `12m`/`3m`/`10m`) | `outbound_action`, `inbound_action`, `default_local_cidr_any`, `inbound`, `outbound` | `inbound[].exit_nat_only` должен быть булевым и допустим **только** в правилах `firewall.inbound` (никогда в `outbound`). |
