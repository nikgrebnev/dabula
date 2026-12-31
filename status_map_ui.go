package nebula

import (
	"net/http"
)

// mapUIHandler serves the self-contained read-only topology & matrix viewer at
// GET /map. The page reads /map.json and /status.json from the same origin so
// it adds zero state to the daemon and requires no external assets.
func mapUIHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write([]byte(mapUIHTML))
	}
}

const mapUIHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>nebula mesh map</title>
<style>
:root{--bg:#0f1419;--panel:#171f27;--line:#26323e;--txt:#e6edf3;--muted:#8b949e;--ok:#2ea043;--warn:#d29922;--bad:#f85149;--accent:#58a6ff;--chain:#a371f7}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font:13px/1.45 system-ui,-apple-system,sans-serif}
header{display:flex;flex-wrap:wrap;align-items:center;gap:12px;padding:12px 18px;background:var(--panel);border-bottom:1px solid var(--line)}
header h1{margin:0;font-size:16px;font-weight:600}
.nav a{color:var(--accent);text-decoration:none;margin-right:10px}.nav a:hover{text-decoration:underline}
.pill{display:inline-block;padding:2px 8px;border-radius:12px;font-size:12px;background:#222d38;color:var(--txt)}
.pill.ok{background:rgba(46,160,67,.2);color:#7ee787}.pill.warn{background:rgba(210,153,34,.2);color:#e3b341}.pill.bad{background:rgba(248,81,73,.2);color:#ff7b72}.pill.chain{background:rgba(163,113,247,.2);color:#d2a8ff}
.controls{margin-left:auto;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
button,select{background:#222d38;color:var(--txt);border:1px solid var(--line);border-radius:6px;padding:4px 10px;font:inherit;cursor:pointer}
button:hover{border-color:var(--accent)}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden}
.seg button{border:0;border-right:1px solid var(--line);border-radius:0;padding:3px 9px;font-size:12px;background:#1c252f;color:var(--muted)}
.seg button:last-child{border-right:0}
.seg button.active{background:rgba(88,166,255,.22);color:#fff}
main{display:grid;grid-template-columns:minmax(360px,540px) minmax(0,1fr);gap:16px;padding:16px}
@media(max-width:1100px){main{grid-template-columns:minmax(0,1fr)}}
section{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px;overflow:hidden;min-width:0}
section h2{margin:0 0 10px;font-size:14px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.muted{color:var(--muted);font-size:12px}
#graph{width:100%;height:460px;display:block;background:#0b1015;border-radius:6px;touch-action:manipulation}
.edge{stroke-opacity:.55;transition:stroke-opacity .15s}.edge.dim{stroke-opacity:.07}.edge.hi{stroke-opacity:1;stroke-width:2.6}.edge.path{stroke-opacity:1;stroke-width:3.2}
.node{cursor:pointer;touch-action:manipulation}.node circle{stroke-width:2;transition:r .15s}.node.sel circle{stroke:#fff;stroke-width:3}
.node text{fill:var(--txt);font-size:11px;font-family:ui-monospace,monospace;pointer-events:none;text-anchor:middle}
.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;max-width:100%}
.scroll{overflow:auto;max-height:480px;max-width:100%}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{padding:4px 6px;border-bottom:1px solid var(--line);text-align:left;white-space:nowrap}
th{position:sticky;top:0;background:var(--panel);z-index:2;color:var(--muted);font-weight:600}
#matrix tbody th{position:sticky;left:0;z-index:2;background:var(--panel);border-right:1px solid var(--line)}
#matrix thead th:first-child{position:sticky;left:0;z-index:3;background:var(--panel);border-right:1px solid var(--line)}
#matrix tr.hl-row th,#matrix th.hl-col{color:#fff;background:#223040}
#matrix td.hl-rc{outline:1px solid rgba(88,166,255,.35)}
#matrix td.m.sel-cell{outline:2px solid #fff;outline-offset:-2px}
td.m{text-align:center;font-family:ui-monospace,monospace;font-size:11px;border-right:1px solid #1d2731;cursor:pointer}
td.m.self{background:#111820;color:var(--muted)}
td.m.g1{background:rgba(46,160,67,.28);color:#aff5b4}
td.m.g2{background:rgba(46,160,67,.14);color:#7ee787}
td.m.y{background:rgba(210,153,34,.22);color:#f2cc60}
td.m.r{background:rgba(248,81,73,.28);color:#ffa198}
td.m.h1{background:rgba(46,160,67,.26);color:#aff5b4}
td.m.h2{background:rgba(88,166,255,.22);color:#a5d6ff}
td.m.h2e{background:rgba(88,166,255,.11);color:#79c0ff}
td.m.h2w{background:rgba(210,153,34,.24);color:#f2cc60}
td.m.h3{background:rgba(163,113,247,.26);color:#d2a8ff}
td.m.hcut{background:rgba(240,136,62,.32);color:#ffa657;font-weight:700}
td.m.h0{background:rgba(248,81,73,.34);color:#ffa198;font-weight:700}
td.m.r2dim{background:rgba(88,166,255,.08);color:#6e9cc9;font-size:10px}
td.m.r3dim{background:rgba(163,113,247,.10);color:#b088f9;font-size:10px}
td.m.none{color:#485664}
button.primary{background:rgba(88,166,255,.2);border-color:var(--accent);color:#fff;font-weight:600}
button.primary:disabled{opacity:.55;cursor:wait}
.bulk-wrap{padding:0 16px 16px}
.badge{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;font-family:ui-monospace,monospace;font-weight:600}
.b-ok{background:rgba(46,160,67,.22);color:#7ee787}
.b-cut{background:rgba(240,136,62,.28);color:#ffa657}
.b-fail{background:rgba(248,81,73,.28);color:#ff7b72}
.b-idle{background:#222d38;color:var(--muted)}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px;padding:0 16px 16px}
@media(max-width:900px){.grid2{grid-template-columns:1fr}}
#detail{margin-top:10px;padding:8px 10px;background:#0b1015;border-radius:6px;font-family:ui-monospace,monospace;font-size:12px;min-height:42px;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word}
.legend{display:flex;gap:10px;flex-wrap:wrap;margin-top:8px;font-size:11px;color:var(--muted)}
.legend span{display:inline-flex;align-items:center;gap:4px}
.sw{width:10px;height:10px;border-radius:2px;display:inline-block}
@media(max-width:720px){
  header{padding:10px 12px;gap:8px}
  .controls{margin-left:0;width:100%}
  main{padding:10px;gap:10px}
  .bulk-wrap,.grid2{padding:0 10px 10px;gap:10px}
  button,select,.seg button{min-height:44px}
  #graph{height:min(68vw,380px);min-height:260px}
}
</style>
</head>
<body>
<header>
  <h1 id="title">nebula mesh map</h1>
  <div id="badges"></div>
  <div class="nav">
    <a href="/status" data-i18n="nav_status">status</a>
    <a href="/status.json">status.json</a>
    <a href="/map.json">map.json</a>
    <a href="/bulk-test">bulk-test</a>
  </div>
  <div class="controls">
    <span class="muted" id="stamp">loading...</span>
    <select id="edgeFilter">
      <option value="all" data-i18n="filter_all">all direct links</option>
      <option value="lossy" data-i18n="filter_lossy">lossy links only</option>
      <option value="relays" data-i18n="filter_relays">relay nodes only</option>
    </select>
    <button id="bulkBtn" class="primary" data-i18n="btn_test_32k" data-i18n-title="btn_test_32k_tip" title="Send 30x1152B (~34.5 KB) bidirectional burst from this node to all peers">Test 32 KB</button>
    <button id="toggleAuto">pause</button>
    <button id="refreshBtn" data-i18n="btn_refresh">refresh</button>
    <div class="seg lang-seg" id="langSeg" role="group" aria-label="Language"><button type="button" data-lang="en" class="active">EN</button><button type="button" data-lang="ru">RU</button></div>
  </div>
</header>

<main>
  <section>
    <h2><span data-i18n="sec_topo">Topology graph</span><span class="muted" id="graphMeta" data-i18n="graph_meta_idle">click a node or cell</span></h2>
    <svg id="graph" viewBox="0 0 520 460"></svg>
    <div id="detail">Click any node or matrix cell to inspect links, hops &amp; detours.</div>
  </section>
  <section>
    <h2>
      <span id="matTitle" data-i18n="sec_matrix">Reachability matrix</span>
      <span class="seg" id="matMode">
        <button type="button" data-mode="hops" class="active" data-i18n="mode_hops">Hops</button>
        <button type="button" data-mode="direct" data-i18n="mode_direct">Direct RTT</button>
        <button type="button" data-mode="rtt" data-i18n="mode_rtt">Effective RTT</button>
      </span>
      <span class="muted" id="matMeta"></span>
    </h2>
    <div class="scroll table-wrap"><table id="matrix"></table></div>
    <div class="legend" id="matLegend"></div>
  </section>
</main>

<div class="bulk-wrap">
  <section>
    <h2><span data-i18n="sec_bulk">32 KB real-data probe (from this node)</span><span class="muted" id="bulkMeta">click "Test 32 KB" or wait for background staggered probe</span></h2>
    <div class="scroll table-wrap"><table id="bulkTbl"></table></div>
  </section>
</div>

<div class="grid2">
  <section>
    <h2><span data-i18n="sec_local">Local peers &amp; uplinks</span><span class="muted" id="uplinkMeta"></span></h2>
    <div class="scroll table-wrap"><table id="peersTbl"></table></div>
  </section>
  <section>
    <h2><span data-i18n="sec_detours">Computed detours &amp; lighthouses</span><span class="muted" id="detMeta"></span></h2>
    <div class="scroll table-wrap">
      <table id="lhTbl"></table>
      <table id="detTbl" style="margin-top:10px"></table>
    </div>
  </section>
</div>

<script>
(function(){
  const SVG_NS = "http://www.w3.org/2000/svg";
  const MAX_AGE_S = 360;
  const I18N = {
    en: {
      page_title: "nebula mesh map",
      default_title: "nebula mesh map",
      nav_status: "status",
      stamp_loading: "loading...",
      stamp_updated: "updated {time}",
      stamp_err: "fetch error: {err}",
      filter_all: "all direct links",
      filter_lossy: "lossy links only",
      filter_relays: "relay nodes only",
      btn_test_32k: "Test 32 KB",
      btn_testing_32k: "Testing 32 KB...",
      btn_test_32k_tip: "Send 30x1152B (~34.5 KB) bidirectional burst from this node to all peers",
      btn_pause: "pause",
      btn_resume: "resume",
      btn_refresh: "refresh",
      sec_topo: "Topology graph",
      graph_meta_idle: "click a node or cell",
      detail_idle: "Click any node or matrix cell to inspect links, hops & detours.",
      sec_matrix: "Reachability matrix",
      mode_hops: "Hops",
      mode_direct: "Direct RTT",
      mode_rtt: "Effective RTT",
      sec_bulk: "32 KB real-data probe (from this node)",
      bulk_meta_idle: "click \"Test 32 KB\" or wait for background staggered probe",
      sec_local: "Local peers & uplinks",
      sec_detours: "Computed detours & lighthouses",
      hdr_up: "up {v}",
      hdr_lighthouse: "lighthouse",
      hdr_relay: "relay",
      hdr_bulkgate_on: "bulkGate: ON",
      hdr_bulkgate_obs: "bulkGate: observe",
      hdr_counts: "peers {p} · direct {d} · relayed {r} · pinned {pin}",
      hdr_fwd: "fwd {n}",
      hdr_chains: "chains {n}",
      via_unreachable: "unreachable",
      via_chain_active: "via {r}->{c} (active)",
      via_relay_active_dir: "via {r} (active, direct exists)",
      via_relay_active: "via {r} (active)",
      via_direct_active: "direct (active)",
      via_direct: "direct",
      via_direct_sym: "direct (sym)",
      via_relay_meas: "via {r}",
      via_relay_est: "via {r} (est)",
      via_chain_meas: "via {r}->{c}",
      via_chain_est: "via {r}->{c} (est)",
      no_rows: "No link map rows yet",
      graph_pair_meta: "{from} -> {to} ({info})",
      graph_pair_hops: "{h}h",
      graph_counts: "{n} nodes · {e} direct edges",
      node_client: "client",
      node_summary: "{lbl}  {ip}  [{flags}]  age={age}s  direct={dir}  lossy={lossy}",
      node_reach: "reachability from {lbl}: 1h={h1}  2h={h2}  3h={h3}  unreachable={h0}",
      node_detours: "local detours -> {ip}: {list}",
      unreachable_upper: "UNREACHABLE",
      hop_1: "1 hop",
      hop_n: "{h} hops",
      pair_det2: "computed 2h relays: {list}",
      pair_det3: "computed 3h chains: {list}",
      pair_meas_hdr: "measured entries ({n}):",
      pair_meas_none: "measured entries: none (on-demand tunnel idle; path above computed from link map)",
      pair_active_tag: " [ACTIVE]",
      pair_line_via: "  via={via}{chain}{uplink} rtt={rtt}ms loss={loss}% age={age}s{bulk}{active}",
      mat_empty: "empty",
      mat_corner: "from \\ to",
      tip_direct: " direct {rtt}ms loss {loss}%{bulk}",
      tip_no_dir_2h: " no direct; reachable in 2h ({via}) ~{rtt}ms",
      tip_no_dir_3h: " no direct; reachable in 3h ({via}) ~{rtt}ms",
      tip_unreach_full: " UNREACHABLE (no direct, no relay, no chain)",
      tip_bulk_local: " ({recv}/{sent} KB, contig {contig} KB)",
      tip_bulk_map: " (from map)",
      tip_bulk_prefix: " 32KB bulk {st}{detail} | {via}",
      tip_1h: " 1 hop ({via}) {rtt}ms{loss}{bulk}",
      tip_2h: " 2 hops ({via}) {tild}{rtt}ms{bulk}",
      tip_3h: " 3 hops ({via}) {tild}{rtt}ms{bulk}",
      tip_eff: " {h}h ({via}) {rtt}ms",
      tip_unreach_short: " UNREACHABLE",
      tip_loss_part: " loss {loss}%",
      mat_meta_hops: "1h: {h1} · 2h: {h2}{pin} · 3h: {h3} · 32K ok: {ok}{bad} · unreachable: {h0}",
      mat_meta_pin: " ({n} pinned)",
      mat_meta_bad: " bad: {n}",
      mat_meta_dir: "direct: {d} · lossy(>20%): {l} · unreachable: {h0}",
      mat_meta_rtt: "1h: {h1} · 2h²: {h2} · 3h³: {h3} · unreachable: {h0}",
      leg_1h_dir: "1h direct",
      leg_2h_meas: "2h relay (measured)",
      leg_2h_est: "2h~ relay (computed, idle)",
      leg_2h_pin: "2h* pinned relay (direct exists)",
      leg_3h: "3h chain",
      leg_16k: "16K! 32KB cut/fail",
      leg_unreach: "✕ UNREACHABLE",
      leg_le12: "≤12ms",
      leg_le35: "≤35ms",
      leg_gt35: ">35ms / 1-20% loss",
      leg_loss20: "loss >20%",
      leg_r2r3: "R2/R3 via relay only",
      leg_eff_1: "direct ms",
      leg_eff_2: "2-hop ms²",
      leg_eff_3: "3-hop ms³",
      badge_pending: "pending",
      badge_ok: "OK 32K",
      badge_cut: "CUT ~{k}K",
      badge_no_tunnel: "NO TUNNEL",
      badge_fail: "FAIL",
      bulk_meta_sweep: "sweep {at} ({ms}ms) · OK {ok} · CUT {cut} · FAIL {fail} · no_tunnel {nt}",
      bulk_meta_bg: "background 32 KB probes: {m}/{tot} peers · click \"Test 32 KB\" for full sweep",
      bulk_meta_prompt: "click \"Test 32 KB\" to send 30x1152B (~34.5 KB) to all peers now",
      th_peer: "peer",
      th_active_path: "active path",
      th_hops: "hops",
      th_delivered: "delivered",
      th_pkts: "pkts",
      th_contig: "contig",
      th_rtt: "rtt",
      th_direct_32k: "direct 32K",
      th_status: "status",
      bulk_same: "same",
      single_uplink: "single uplink",
      th_path: "path",
      th_loss: "loss",
      th_32k: "32K",
      th_remote: "remote",
      th_fwd: "fwd",
      th_lh: "lighthouse",
      th_source: "source",
      th_state: "state",
      th_from: "from",
      th_seen: "seen",
      never: "never",
      detours_count: "{n} detours",
      th_target: "target",
      th_via: "via",
      th_cost_ms: "cost ms",
      bulk_sending: "sending 30x1152B (~34.5 KB) bursts to all peers...",
      bulk_cooldown: "cooldown active — retry in {s}s",
      bulk_running: "bulk test already running",
      bulk_err: "bulk test error: {err}",
      bulk_fail: "bulk test failed: {err}",
      kb_unit: "KB",
      ms_unit: "ms",
      s_unit: "s",
      hop_short: "h"
    },
    ru: {
      page_title: "Карта mesh-сети Nebula",
      default_title: "Карта mesh-сети Nebula",
      nav_status: "статус",
      stamp_loading: "загрузка...",
      stamp_updated: "обновлено {time}",
      stamp_err: "ошибка загрузки: {err}",
      filter_all: "все прямые каналы",
      filter_lossy: "только каналы с потерями",
      filter_relays: "только узлы-ретрансляторы",
      btn_test_32k: "Тест 32 КБ",
      btn_testing_32k: "Тест 32 КБ...",
      btn_test_32k_tip: "Отправить двунаправленную серию 30×1152 Б (~34,5 КБ) с этого узла ко всем пирам",
      btn_pause: "пауза",
      btn_resume: "продолжить",
      btn_refresh: "обновить",
      sec_topo: "Граф топологии",
      graph_meta_idle: "нажмите на узел или ячейку",
      detail_idle: "Нажмите на любой узел или ячейку матрицы, чтобы просмотреть каналы, хопы и обходы.",
      sec_matrix: "Матрица связности",
      mode_hops: "Хопы",
      mode_direct: "Прямой RTT",
      mode_rtt: "Итоговый RTT",
      sec_bulk: "Проба реальными данными 32 КБ (с этого узла)",
      bulk_meta_idle: "нажмите «Тест 32 КБ» или дождитесь фоновой поэтапной пробы",
      sec_local: "Локальные пиры и аплинки",
      sec_detours: "Расчётные обходы и маяки",
      hdr_up: "аптайм {v}",
      hdr_lighthouse: "маяк",
      hdr_relay: "ретранслятор",
      hdr_bulkgate_on: "bulkGate: ВКЛ",
      hdr_bulkgate_obs: "bulkGate: наблюдение",
      hdr_counts: "пиры {p} · прямые {d} · через ретранслятор {r} · закреплено {pin}",
      hdr_fwd: "пересылка {n}",
      hdr_chains: "цепочки {n}",
      via_unreachable: "недоступен",
      via_chain_active: "через {r}->{c} (активен)",
      via_relay_active_dir: "через {r} (активен, есть прямой)",
      via_relay_active: "через {r} (активен)",
      via_direct_active: "прямой (активен)",
      via_direct: "прямой",
      via_direct_sym: "прямой (симм.)",
      via_relay_meas: "через {r}",
      via_relay_est: "через {r} (расчёт)",
      via_chain_meas: "через {r}->{c}",
      via_chain_est: "через {r}->{c} (расчёт)",
      no_rows: "Данных карты связей пока нет",
      graph_pair_meta: "{from} -> {to} ({info})",
      graph_pair_hops: "{h} х.",
      graph_counts: "узлов: {n} · прямых рёбер: {e}",
      node_client: "клиент",
      node_summary: "{lbl}  {ip}  [{flags}]  возраст={age}с  прямых={dir}  с потерями={lossy}",
      node_reach: "достижимость от {lbl}: 1х={h1}  2х={h2}  3х={h3}  недоступно={h0}",
      node_detours: "локальные обходы -> {ip}: {list}",
      unreachable_upper: "НЕДОСТУПЕН",
      hop_1: "1 хоп",
      hop_n: "{h} хопа",
      pair_det2: "расчётные ретрансляторы (2х): {list}",
      pair_det3: "расчётные цепочки (3х): {list}",
      pair_meas_hdr: "измеренные маршруты ({n}):",
      pair_meas_none: "измеренные маршруты: нет (туннель по требованию неактивен; путь выше рассчитан по карте)",
      pair_active_tag: " [АКТИВЕН]",
      pair_line_via: "  через={via}{chain}{uplink} RTT={rtt}мс потери={loss}% возраст={age}с{bulk}{active}",
      mat_empty: "пусто",
      mat_corner: "от \\ к",
      tip_direct: " прямой {rtt}мс потери {loss}%{bulk}",
      tip_no_dir_2h: " нет прямого; достижим за 2х ({via}) ~{rtt}мс",
      tip_no_dir_3h: " нет прямого; достижим за 3х ({via}) ~{rtt}мс",
      tip_unreach_full: " НЕДОСТУПЕН (нет прямого канала, ретранслятора и цепочки)",
      tip_bulk_local: " ({recv}/{sent} КБ, непрерывно {contig} КБ)",
      tip_bulk_map: " (по карте)",
      tip_bulk_prefix: " проба 32КБ {st}{detail} | {via}",
      tip_1h: " 1 хоп ({via}) {rtt}мс{loss}{bulk}",
      tip_2h: " 2 хопа ({via}) {tild}{rtt}мс{bulk}",
      tip_3h: " 3 хопа ({via}) {tild}{rtt}мс{bulk}",
      tip_eff: " {h}х ({via}) {rtt}мс",
      tip_unreach_short: " НЕДОСТУПЕН",
      tip_loss_part: " потери {loss}%",
      mat_meta_hops: "1х: {h1} · 2х: {h2}{pin} · 3х: {h3} · 32K ok: {ok}{bad} · недоступно: {h0}",
      mat_meta_pin: " ({n} закрепл.)",
      mat_meta_bad: " сбой: {n}",
      mat_meta_dir: "прямые: {d} · потери(>20%): {l} · недоступно: {h0}",
      mat_meta_rtt: "1х: {h1} · 2х²: {h2} · 3х³: {h3} · недоступно: {h0}",
      leg_1h_dir: "1х прямой",
      leg_2h_meas: "2х ретранслятор (измерен)",
      leg_2h_est: "2х~ ретранслятор (расчёт, неактивен)",
      leg_2h_pin: "2х* закрепл. ретранслятор (есть прямой)",
      leg_3h: "3х цепочка",
      leg_16k: "16K! обрыв/сбой 32 КБ",
      leg_unreach: "✕ НЕДОСТУПЕН",
      leg_le12: "≤12 мс",
      leg_le35: "≤35 мс",
      leg_gt35: ">35 мс / потери 1–20%",
      leg_loss20: "потери >20%",
      leg_r2r3: "R2/R3 только через ретранслятор",
      leg_eff_1: "прямой, мс",
      leg_eff_2: "2 хопа, мс²",
      leg_eff_3: "3 хопа, мс³",
      badge_pending: "ожидание",
      badge_ok: "OK 32K",
      badge_cut: "ОБРЫВ ~{k}K",
      badge_no_tunnel: "НЕТ ТУННЕЛЯ",
      badge_fail: "СБОЙ",
      bulk_meta_sweep: "прогон {at} ({ms}мс) · OK {ok} · ОБРЫВ {cut} · СБОЙ {fail} · нет туннеля {nt}",
      bulk_meta_bg: "фоновые пробы 32 КБ: {m}/{tot} пиров · нажмите «Тест 32 КБ» для полного прогона",
      bulk_meta_prompt: "нажмите «Тест 32 КБ», чтобы отправить 30×1152 Б (~34,5 КБ) всем пирам",
      th_peer: "пир",
      th_active_path: "активный путь",
      th_hops: "хопы",
      th_delivered: "доставлено",
      th_pkts: "пакеты",
      th_contig: "непрерывно",
      th_rtt: "RTT",
      th_direct_32k: "прямой 32K",
      th_status: "статус",
      bulk_same: "тот же",
      single_uplink: "один аплинк",
      th_path: "путь",
      th_loss: "потери",
      th_32k: "32K",
      th_remote: "внешний адрес",
      th_fwd: "пересылка",
      th_lh: "маяк",
      th_source: "источник",
      th_state: "состояние",
      th_from: "от",
      th_seen: "активность",
      never: "никогда",
      detours_count: "обходов: {n}",
      th_target: "цель",
      th_via: "через",
      th_cost_ms: "стоимость, мс",
      bulk_sending: "отправка серий 30×1152 Б (~34,5 КБ) всем пирам...",
      bulk_cooldown: "действует пауза — повтор через {s} с",
      bulk_running: "тест 32 КБ уже выполняется",
      bulk_err: "ошибка теста 32 КБ: {err}",
      bulk_fail: "сбой теста 32 КБ: {err}",
      kb_unit: "КБ",
      ms_unit: "мс",
      s_unit: "с",
      hop_short: "х"
    }
  };
  let lang = "en", auto = true, timer = null, bulkTesting = false, stampState = {kind:"loading", value:""}, selected = null, selectedPair = null, matMode = "hops", lastMap = null, lastStatus = null, lastBulk = null, lastModel = null, nameByIp = new Map();

  function detectLang(){
    try {
      const q = new URLSearchParams(window.location.search).get("lang");
      if(q === "ru" || q === "en") return q;
    } catch(_e){}
    try {
      const s = localStorage.getItem("dabula_lang");
      if(s === "ru" || s === "en") return s;
    } catch(_e){}
    return "en";
  }
  function t(key, vars){
    const dict = I18N[lang] || I18N.en;
    let s = dict[key] !== undefined ? dict[key] : (I18N.en[key] !== undefined ? I18N.en[key] : key);
    if(vars){
      for(const [k, v] of Object.entries(vars)){
        s = s.split("{" + k + "}").join(v === undefined || v === null ? "" : String(v));
      }
    }
    return s;
  }
  function renderStamp(){
    const elStamp = document.getElementById("stamp");
    if(stampState.kind === "updated") elStamp.textContent = t("stamp_updated", {time: stampState.value});
    else if(stampState.kind === "err") elStamp.textContent = t("stamp_err", {err: stampState.value});
    else elStamp.textContent = t("stamp_loading");
  }
  function applyLang(nextLang, persist){
    lang = (nextLang === "ru") ? "ru" : "en";
    if(persist){
      try { localStorage.setItem("dabula_lang", lang); } catch(_e){}
    }
    document.documentElement.lang = lang;
    document.title = t("page_title");
    document.querySelectorAll("#langSeg button[data-lang]").forEach(b=>{
      const active = b.getAttribute("data-lang") === lang;
      b.classList.toggle("active", active);
      b.setAttribute("aria-pressed", active ? "true" : "false");
    });
    document.querySelectorAll("[data-i18n]").forEach(node=>{
      const k = node.getAttribute("data-i18n");
      node.textContent = t(k);
    });
    document.querySelectorAll("[data-i18n-title]").forEach(node=>{
      node.setAttribute("title", t(node.getAttribute("data-i18n-title")));
    });
    document.getElementById("toggleAuto").textContent = t(auto ? "btn_pause" : "btn_resume");
    document.getElementById("bulkBtn").textContent = t(bulkTesting ? "btn_testing_32k" : "btn_test_32k");
    renderStamp();
    if(lastStatus){
      renderHeader(lastStatus);
    } else {
      document.getElementById("title").textContent = t("default_title");
    }
    if(lastMap){
      const rows = (lastMap.rows ? lastMap.rows.slice() : []).sort((a,b)=>ipNum(a.origin)-ipNum(b.origin));
      lastModel = buildHopModel(rows);
      renderGraph(lastMap);
      renderMatrix(lastMap);
      if(!selected && !selectedPair){
        document.getElementById("detail").textContent = t("detail_idle");
      }
    } else {
      document.getElementById("detail").textContent = t("detail_idle");
      document.getElementById("graphMeta").textContent = t("graph_meta_idle");
    }
    if(lastStatus || lastBulk){
      renderBulk(lastStatus, lastBulk);
    } else if(!bulkTesting){
      document.getElementById("bulkMeta").textContent = t("bulk_meta_idle");
    }
    if(lastStatus || lastMap){
      renderLocal(lastStatus, lastMap);
    }
  }

  function el(tag, attrs, text){
    const e = document.createElement(tag);
    if(attrs) for(const [k,v] of Object.entries(attrs)) e.setAttribute(k, v);
    if(text !== undefined) e.textContent = text;
    return e;
  }
  function svgEl(tag, attrs){
    const e = document.createElementNS(SVG_NS, tag);
    if(attrs) for(const [k,v] of Object.entries(attrs)) e.setAttribute(k, String(v));
    return e;
  }
  function shortIp(ip){
    const p = ip.split(".");
    return p.length === 4 ? "." + p[3] : ip;
  }
  function nodeName(ip){
    return nameByIp.get(ip) || "";
  }
  function nodeLabel(ip){
    const n = nodeName(ip);
    return n ? (n + " (" + shortIp(ip) + ")") : shortIp(ip);
  }
  function rebuildNames(st, map){
    nameByIp = new Map();
    if(map && map.rows){
      for(const r of map.rows){
        if(r.origin && r.name) nameByIp.set(r.origin, r.name);
      }
    }
    if(st){
      if(st.self && st.selfName) nameByIp.set(st.self, st.selfName);
      for(const p of (st.peers || [])){
        if(p.name){
          for(const ip of (p.vpnAddrs || [])) nameByIp.set(ip, p.name);
        }
      }
    }
  }
  function ipNum(ip){
    const p = ip.split(".");
    return p.length === 4 ? ((+p[0]<<24)|(+p[1]<<16)|(+p[2]<<8)|+p[3])>>>0 : 0;
  }
  function linkCost(rttMs, lossPct){
    const lp = Math.min(100, Math.max(0, lossPct || 0));
    return (rttMs || 0) * (1 + 3 * lp / 100);
  }
  function bestDirect(entries, peer){
    let best = null;
    for(const e of (entries || [])){
      if(e.peer !== peer || e.via !== "direct" || e.chain) continue;
      if(!best || (e.lossPct < best.lossPct) || (e.lossPct === best.lossPct && e.rttMs < best.rttMs)){
        best = e;
      }
    }
    return best;
  }

  // Mirror detours.go reachability & hop calculation across all node pairs.
  function buildHopModel(rows){
    const byOrigin = new Map(rows.map(r=>[r.origin, r]));
    const links = new Map();
    const dead = new Map();
    const relays = [];
    const chainNodes = [];

    for(const r of rows){
      const o = r.origin;
      const isRelay = !!r.amRelay && !r.lowMtu;
      if(isRelay) relays.push(o);
      if(isRelay && r.chainReady) chainNodes.push(o);
      for(const e of (r.entries || [])){
        if(e.via !== "direct" || e.chain || e.peer === o) continue;
        if((e.ageS || 0) > MAX_AGE_S) continue;
        if(e.lossPct >= 100){
          if(!dead.has(o)) dead.set(o, new Set());
          dead.get(o).add(e.peer);
        } else if(e.rttMs > 0){
          const cost = linkCost(e.rttMs, e.lossPct);
          if(!links.has(o)) links.set(o, new Map());
          const prev = links.get(o).get(e.peer);
          if(!prev || cost < prev.cost){
            links.get(o).set(e.peer, {cost, rttMs:e.rttMs, lossPct:e.lossPct, ageS:e.ageS || 0, own:true});
          }
        }
      }
    }

    function directLink(a, b){
      const own = links.get(a)?.get(b);
      if(own) return own;
      if(dead.get(a)?.has(b)) return null;
      const rev = links.get(b)?.get(a);
      return rev ? {...rev, own:false} : null;
    }

    function computePair(a, b){
      const rowA = byOrigin.get(a);
      const dir = directLink(a, b);
      const measuredRelays = [];
      const measuredChains = [];
      let activeEntry = null;
      for(const e of (rowA?.entries || [])){
        if(e.peer !== b) continue;
        if(e.active) activeEntry = e;
        if(e.via === "direct" || e.lossPct >= 100) continue;
        const item = {via:e.via, chain:e.chain || "", rttMs:e.rttMs, lossPct:e.lossPct, cost:linkCost(e.rttMs, e.lossPct), measured:true};
        if(e.chain) measuredChains.push(item);
        else measuredRelays.push(item);
      }
      measuredRelays.sort((x,y)=>x.cost - y.cost || x.via.localeCompare(y.via));
      measuredChains.sort((x,y)=>x.cost - y.cost || x.via.localeCompare(y.via));

      // For the current node's own row, /status.json gives the exact live active path.
      let selfPeer = null;
      if(lastStatus && lastStatus.self === a && lastStatus.peers){
        selfPeer = lastStatus.peers.find(p=>(p.vpnAddrs||[]).includes(b)) || null;
      }

      const det2 = [];
      for(const x of relays){
        if(x === a || x === b) continue;
        const l1 = directLink(a, x), l2 = directLink(x, b);
        if(!l1 || !l2) continue;
        det2.push({via:x, chain:"", rttMs:l1.rttMs + l2.rttMs, lossPct:Math.max(l1.lossPct, l2.lossPct), cost:l1.cost + l2.cost, measured:false});
      }
      det2.sort((x,y)=>x.cost - y.cost || x.via.localeCompare(y.via));

      let det3 = [];
      if(!det2.length){
        const firsts = chainNodes.filter(n=>n !== a && n !== b && directLink(a, n));
        const seconds = chainNodes.filter(n=>n !== a && n !== b && directLink(n, b));
        for(const x of firsts){
          const l1 = directLink(a, x);
          for(const y of seconds){
            if(y === x) continue;
            const l2 = directLink(x, y), l3 = directLink(y, b);
            if(!l2 || !l3) continue;
            det3.push({via:x, chain:y, rttMs:l1.rttMs + l2.rttMs + l3.rttMs, lossPct:Math.max(l1.lossPct, l2.lossPct, l3.lossPct), cost:l1.cost + l2.cost + l3.cost, measured:false});
          }
        }
        det3.sort((x,y)=>x.cost - y.cost || x.via.localeCompare(y.via) || x.chain.localeCompare(y.chain));
      }

      const best2 = measuredRelays[0] || det2[0] || null;
      const best3 = measuredChains[0] || det3[0] || null;
      let hops = 0, pathNodes = [], rttMs = 0, lossPct = 100, measured = false, directLossyDetour = false, viaLabel = t("via_unreachable");

      if(selfPeer){
        const srtt = selfPeer.rttMs !== undefined ? selfPeer.rttMs : (dir ? dir.rttMs : 0);
        const sloss = selfPeer.lossPct !== undefined ? selfPeer.lossPct : 0;
        if(selfPeer.pinnedRelay){
          if(selfPeer.pinnedChainNext){
            hops = 3; pathNodes = [a, selfPeer.pinnedRelay, selfPeer.pinnedChainNext, b]; rttMs = srtt; lossPct = sloss; measured = true;
            viaLabel = t("via_chain_active", {r: shortIp(selfPeer.pinnedRelay), c: shortIp(selfPeer.pinnedChainNext)});
          } else {
            hops = 2; pathNodes = [a, selfPeer.pinnedRelay, b]; rttMs = srtt; lossPct = sloss; measured = true;
            directLossyDetour = !!dir;
            viaLabel = t(dir ? "via_relay_active_dir" : "via_relay_active", {r: shortIp(selfPeer.pinnedRelay)});
          }
        } else if(selfPeer.path === "direct"){
          hops = 1; pathNodes = [a, b]; rttMs = srtt; lossPct = sloss; measured = true;
          viaLabel = t("via_direct_active");
        } else if(selfPeer.relaysToMe && selfPeer.relaysToMe.length){
          const rx = selfPeer.relaysToMe[0];
          hops = 2; pathNodes = [a, rx, b]; rttMs = srtt; lossPct = sloss; measured = true;
          viaLabel = t("via_relay_active", {r: shortIp(rx)});
        }
      }

      if(!hops && activeEntry){
        if(activeEntry.via === "direct"){
          hops = 1; pathNodes = [a, b]; rttMs = activeEntry.rttMs; lossPct = activeEntry.lossPct; measured = true;
          viaLabel = t("via_direct_active");
        } else if(activeEntry.chain){
          hops = 3; pathNodes = [a, activeEntry.via, activeEntry.chain, b]; rttMs = activeEntry.rttMs; lossPct = activeEntry.lossPct; measured = true;
          viaLabel = t("via_chain_active", {r: shortIp(activeEntry.via), c: shortIp(activeEntry.chain)});
        } else {
          hops = 2; pathNodes = [a, activeEntry.via, b]; rttMs = activeEntry.rttMs; lossPct = activeEntry.lossPct; measured = true;
          directLossyDetour = !!dir;
          viaLabel = t(dir ? "via_relay_active_dir" : "via_relay_active", {r: shortIp(activeEntry.via)});
        }
      }

      if(!hops){
        if(dir){
          hops = 1; pathNodes = [a, b]; rttMs = dir.rttMs; lossPct = dir.lossPct; measured = dir.own;
          viaLabel = t(dir.own ? "via_direct" : "via_direct_sym");
        } else if(best2){
          hops = 2; pathNodes = [a, best2.via, b]; rttMs = best2.rttMs; lossPct = best2.lossPct; measured = best2.measured;
          viaLabel = t(best2.measured ? "via_relay_meas" : "via_relay_est", {r: shortIp(best2.via)});
        } else if(best3){
          hops = 3; pathNodes = [a, best3.via, best3.chain, b]; rttMs = best3.rttMs; lossPct = best3.lossPct; measured = best3.measured;
          viaLabel = t(best3.measured ? "via_chain_meas" : "via_chain_est", {r: shortIp(best3.via), c: shortIp(best3.chain)});
        }
      }

      let activeBulk = "";
      if(activeEntry && activeEntry.bulk) activeBulk = activeEntry.bulk;
      else if(dir && rowA){
        const de = bestDirect(rowA.entries, b);
        if(de && de.bulk) activeBulk = de.bulk;
      }

      return {hops, pathNodes, rttMs, lossPct, measured, directLossyDetour, viaLabel, activeBulk, dir, best2, best3, topDet2:det2.slice(0, 3), topDet3:det3.slice(0, 3)};
    }

    const pairs = new Map();
    for(const a of rows){
      for(const b of rows){
        if(a.origin === b.origin) continue;
        pairs.set(a.origin + "|" + b.origin, computePair(a.origin, b.origin));
      }
    }
    return {byOrigin, pairs};
  }

  function cellClass(e){
    if(!e) return "none";
    if(e.lossPct > 20) return "r";
    if(e.lossPct > 0) return "y";
    if(e.rttMs <= 12) return "g1";
    if(e.rttMs <= 35) return "g2";
    return "y";
  }
  function hopCellClass(info){
    if(info.hops === 0) return "h0";
    if(info.hops === 1) return info.lossPct > 20 ? "y" : "h1";
    if(info.hops === 2) return info.directLossyDetour ? "h2w" : (info.measured ? "h2" : "h2e");
    return "h3";
  }
  function edgeColor(e){
    if(e.lossPct > 20) return "#f85149";
    if(e.rttMs <= 15) return "#2ea043";
    if(e.rttMs <= 40) return "#58a6ff";
    return "#d29922";
  }

  function renderHeader(st){
    const b = document.getElementById("badges");
    b.textContent = "";
    if(!st) return;
    document.getElementById("title").textContent = "nebula " + (st.version || "") + (st.selfName ? " · " + st.selfName : "");
    const add = (cls, txt) => b.appendChild(el("span", {class:"pill " + cls}, txt));
    add("", t("hdr_up", {v: st.uptime || "?"}));
    if(st.amLighthouse) add("ok", t("hdr_lighthouse"));
    if(st.amRelay) add("ok", t("hdr_relay"));
    add(st.bulkGate ? "ok" : "warn", t(st.bulkGate ? "hdr_bulkgate_on" : "hdr_bulkgate_obs"));
    const c = st.counts || {};
    add("", t("hdr_counts", {p: c.peers||0, d: c.direct||0, r: c.relayed||0, pin: c.pinned||0}));
    if(c.relaysThroughMe) add("", t("hdr_fwd", {n: c.relaysThroughMe}));
    if(c.chainsThroughMe) add("chain", t("hdr_chains", {n: c.chainsThroughMe}));
  }

  function renderGraph(map){
    const svg = document.getElementById("graph");
    svg.textContent = "";
    const rows = (map && map.rows ? map.rows.slice() : []).sort((a,b)=>ipNum(a.origin)-ipNum(b.origin));
    if(!rows.length){
      const txt = svgEl("text", {x:260, y:230, fill:"#8b949e", "text-anchor":"middle"});
      txt.textContent = t("no_rows");
      svg.appendChild(txt);
      document.getElementById("graphMeta").textContent = t("graph_meta_idle");
      return;
    }
    const filter = document.getElementById("edgeFilter").value;
    const byOrigin = lastModel ? lastModel.byOrigin : new Map(rows.map(r=>[r.origin, r]));
    const pos = new Map();
    const cx = 260, cy = 230, rad = Math.min(165, 100 + rows.length * 3.5);
    rows.forEach((r, i)=>{
      const ang = (2 * Math.PI * i / rows.length) - Math.PI / 2;
      pos.set(r.origin, {x: cx + rad * Math.cos(ang), y: cy + rad * Math.sin(ang)});
    });

    const gEdges = svgEl("g", {});
    const gPath = svgEl("g", {});
    const gNodes = svgEl("g", {});
    svg.appendChild(gEdges);
    svg.appendChild(gPath);
    svg.appendChild(gNodes);

    const pairInfo = selectedPair && lastModel ? lastModel.pairs.get(selectedPair.from + "|" + selectedPair.to) : null;
    const pathSet = new Set(pairInfo ? pairInfo.pathNodes : []);

    let edgeCount = 0;
    for(let i = 0; i < rows.length; i++){
      for(let j = i + 1; j < rows.length; j++){
        const a = rows[i], b = rows[j];
        if(filter === "relays" && (!a.amRelay || !b.amRelay)) continue;
        const e1 = bestDirect(a.entries, b.origin);
        const e2 = bestDirect(b.entries, a.origin);
        const e = e1 && e2 ? (e1.lossPct >= e2.lossPct ? e1 : e2) : (e1 || e2);
        if(!e) continue;
        if(filter === "lossy" && e.lossPct < 1) continue;
        if(e.lossPct >= 100) continue;
        edgeCount++;
        const p1 = pos.get(a.origin), p2 = pos.get(b.origin);
        const touchSel = selected && (a.origin === selected || b.origin === selected);
        const cls = "edge" + (pairInfo ? " dim" : (selected ? (touchSel ? " hi" : " dim") : ""));
        const line = svgEl("line", {
          x1:p1.x.toFixed(1), y1:p1.y.toFixed(1), x2:p2.x.toFixed(1), y2:p2.y.toFixed(1),
          stroke:edgeColor(e), "stroke-width":touchSel ? 2.4 : 1.2, class:cls
        });
        if(e.lossPct > 20) line.setAttribute("stroke-dasharray", "4 3");
        gEdges.appendChild(line);
      }
    }

    if(pairInfo && pairInfo.pathNodes.length >= 2){
      const pColor = pairInfo.hops === 1 ? "#2ea043" : (pairInfo.hops === 2 ? "#58a6ff" : "#a371f7");
      for(let k = 0; k < pairInfo.pathNodes.length - 1; k++){
        const p1 = pos.get(pairInfo.pathNodes[k]), p2 = pos.get(pairInfo.pathNodes[k + 1]);
        if(!p1 || !p2) continue;
        const line = svgEl("line", {
          x1:p1.x.toFixed(1), y1:p1.y.toFixed(1), x2:p2.x.toFixed(1), y2:p2.y.toFixed(1),
          stroke:pColor, class:"edge path"
        });
        if(!pairInfo.measured) line.setAttribute("stroke-dasharray", "6 3");
        gPath.appendChild(line);
      }
    }

    document.getElementById("graphMeta").textContent = pairInfo
      ? t("graph_pair_meta", {from: nodeLabel(selectedPair.from), to: nodeLabel(selectedPair.to), info: pairInfo.hops ? t("graph_pair_hops", {h: pairInfo.hops}) : t("via_unreachable")})
      : t("graph_counts", {n: rows.length, e: edgeCount});

    for(const r of rows){
      const p = pos.get(r.origin);
      const isSel = selected === r.origin || pathSet.has(r.origin);
      const g = svgEl("g", {class:"node" + (isSel ? " sel" : "")});
      const fill = r.chainReady ? "#a371f7" : (r.lowMtu ? "#d29922" : (r.amRelay ? "#2ea043" : "#58a6ff"));
      const c = svgEl("circle", {cx:p.x.toFixed(1), cy:p.y.toFixed(1), r:isSel ? 13 : 10, fill:fill, stroke:"#0f1419"});
      const lbl = svgEl("text", {x:p.x.toFixed(1), y:(p.y + 4).toFixed(1)});
      lbl.textContent = shortIp(r.origin);
      g.appendChild(c);
      g.appendChild(lbl);
      const nm = nodeName(r.origin);
      if(nm){
        const dx = p.x - cx, dy = p.y - cy, dist = Math.hypot(dx, dy) || 1;
        const lx = p.x + (dx / dist) * 23, ly = p.y + (dy / dist) * 23 + 3;
        const nl = svgEl("text", {x:lx.toFixed(1), y:ly.toFixed(1), fill:"#8b949e", "font-size":"10"});
        nl.textContent = nm;
        g.appendChild(nl);
      }
      g.addEventListener("click", ()=>{
        selectedPair = null;
        selected = (selected === r.origin) ? null : r.origin;
        showNodeDetail(selected, byOrigin);
        renderGraph(lastMap);
        renderMatrix(lastMap);
      });
      gNodes.appendChild(g);
    }
    if(selectedPair && lastModel) showPairDetail(selectedPair.from, selectedPair.to);
    else if(selected && byOrigin.has(selected)) showNodeDetail(selected, byOrigin);
  }

  function showNodeDetail(origin, byOrigin){
    const box = document.getElementById("detail");
    if(!origin || !byOrigin.has(origin)){
      box.textContent = t("detail_idle");
      return;
    }
    const r = byOrigin.get(origin);
    const flags = [];
    if(r.amRelay) flags.push("amRelay");
    if(r.chainReady) flags.push("chainReady");
    if(r.lowMtu) flags.push("lowMtu");
    if(r.exitNat) flags.push("exitNat");
    const directs = (r.entries || []).filter(e=>e.via==="direct" && !e.chain && e.lossPct < 100);
    const lossy = directs.filter(e=>e.lossPct >= 5);
    const hc = [0, 0, 0, 0];
    if(lastModel){
      for(const o2 of byOrigin.keys()){
        if(o2 === origin) continue;
        const info = lastModel.pairs.get(origin + "|" + o2);
        if(info) hc[info.hops]++;
      }
    }
    let txt = t("node_summary", {lbl: nodeLabel(origin), ip: origin, flags: flags.join(", ") || t("node_client"), age: r.ageS, dir: directs.length, lossy: lossy.length});
    txt += "\n" + t("node_reach", {lbl: nodeLabel(origin), h1: hc[1], h2: hc[2], h3: hc[3], h0: hc[0]});
    if(lastMap && lastMap.detours){
      const ds = lastMap.detours.filter(d=>d.target === origin);
      if(ds.length){
        txt += "\n" + t("node_detours", {ip: origin, list: ds.map(d=>(d.chain ? d.relay + "->" + d.chain : d.relay) + " (" + d.costMs + t("ms_unit") + ")").join(", ")});
      }
    }
    box.textContent = txt;
  }

  function showPairDetail(fromIp, toIp){
    const box = document.getElementById("detail");
    if(!lastModel || !lastModel.byOrigin.has(fromIp)) return;
    const r = lastModel.byOrigin.get(fromIp);
    const info = lastModel.pairs.get(fromIp + "|" + toIp);
    const lines = [];
    if(info){
      const route = info.pathNodes.length ? info.pathNodes.map(nodeLabel).join(" -> ") : t("unreachable_upper");
      const hopLbl = info.hops ? (info.hops === 1 ? t("hop_1") : t("hop_n", {h: info.hops})) : t("unreachable_upper");
      lines.push(nodeLabel(fromIp) + " -> " + nodeLabel(toIp) + "  |  " + hopLbl + "  [" + route + "]  " + (info.hops ? (info.measured ? "" : "~") + info.rttMs.toFixed(1) + t("ms_unit") + " (" + info.viaLabel + ")" : "") + (info.activeBulk ? "  32K=" + info.activeBulk : ""));
      if(info.topDet2.length){
        lines.push(t("pair_det2", {list: info.topDet2.map(d=>nodeLabel(d.via) + " (~" + d.rttMs.toFixed(1) + t("ms_unit") + ")").join(", ")}));
      } else if(info.topDet3.length){
        lines.push(t("pair_det3", {list: info.topDet3.map(d=>nodeLabel(d.via) + "->" + nodeLabel(d.chain) + " (~" + d.rttMs.toFixed(1) + t("ms_unit") + ")").join(", ")}));
      }
    } else {
      lines.push(nodeLabel(fromIp) + " -> " + nodeLabel(toIp));
    }
    const all = (r.entries || []).filter(x=>x.peer === toIp);
    if(all.length){
      lines.push(t("pair_meas_hdr", {n: all.length}));
      for(const x of all){
        lines.push(t("pair_line_via", {
          via: x.via,
          chain: x.chain ? "->" + x.chain : "",
          uplink: x.uplink ? " u" + x.uplink : "",
          rtt: x.rttMs,
          loss: x.lossPct,
          age: x.ageS,
          bulk: x.bulk ? " 32K=" + x.bulk : "",
          active: x.active ? t("pair_active_tag") : ""
        }));
      }
    } else {
      lines.push(t("pair_meas_none"));
    }
    box.textContent = lines.join("\n");
  }

  function renderMatrix(map){
    const tbl = document.getElementById("matrix");
    tbl.textContent = "";
    const rows = (map && map.rows ? map.rows.slice() : []).sort((a,b)=>ipNum(a.origin)-ipNum(b.origin));
    if(!rows.length){
      document.getElementById("matMeta").textContent = t("mat_empty");
      return;
    }
    const model = lastModel || buildHopModel(rows);
    const thead = el("thead"), htr = el("tr");
    htr.appendChild(el("th", {}, t("mat_corner")));
    const colHeaders = [];
    for(const c of rows){
      const nm = nodeName(c.origin);
      const th = el("th", {title:c.origin + (nm ? " (" + nm + ")" : "")}, nm ? (shortIp(c.origin) + " " + nm) : shortIp(c.origin));
      colHeaders.push(th);
      htr.appendChild(th);
    }
    thead.appendChild(htr);
    tbl.appendChild(thead);

    const tbody = el("tbody");
    let directCells = 0, lossyCells = 0, bulkOk = 0, bulkBad = 0;
    const hopCounts = [0, 0, 0, 0];
    let detouredDirect = 0;
    const cellGrid = [];

    for(let ri = 0; ri < rows.length; ri++){
      const r = rows[ri];
      const tr = el("tr");
      const tag = (r.chainReady ? "C" : "") + (r.lowMtu ? "L" : "") + (r.amRelay ? "R" : "") + (r.exitNat ? "E" : "");
      const rnm = nodeName(r.origin);
      tr.appendChild(el("th", {title:r.origin + (rnm ? " (" + rnm + ")" : "") + " age=" + r.ageS + "s"}, shortIp(r.origin) + (rnm ? " " + rnm : "") + (tag ? " [" + tag + "]" : "")));
      const rowCells = [];
      for(let ci = 0; ci < rows.length; ci++){
        const c = rows[ci];
        if(r.origin === c.origin){
          const selfTd = el("td", {class:"m self"}, "·");
          rowCells.push(selfTd);
          tr.appendChild(selfTd);
          continue;
        }
        const info = model.pairs.get(r.origin + "|" + c.origin);
        if(info){
          hopCounts[info.hops]++;
          if(info.directLossyDetour) detouredDirect++;
        }
        let txt = "✕", cls = "h0", tip = nodeLabel(r.origin) + " -> " + nodeLabel(c.origin);
        const selfBulk = (lastStatus && lastStatus.self === r.origin) ? localBulkFor(c.origin) : null;
        const mapBulkState = info ? info.activeBulk : "";
        const effBulkState = (selfBulk && selfBulk.state) ? selfBulk.state : mapBulkState;
        if(effBulkState === "ok") bulkOk++;
        else if(effBulkState === "cut" || effBulkState === "fail") bulkBad++;
        if(matMode === "direct"){
          const e = bestDirect(r.entries, c.origin);
          if(e && e.lossPct < 100) directCells++;
          if(e && e.lossPct > 20 && e.lossPct < 100) lossyCells++;
          if(e){
            txt = e.lossPct >= 100 ? "X" : (e.lossPct > 0 ? e.rttMs.toFixed(0) + "/" + e.lossPct.toFixed(0) + "%" : e.rttMs.toFixed(1));
            cls = cellClass(e);
            tip += t("tip_direct", {rtt: e.rttMs, loss: e.lossPct, bulk: e.bulk ? " 32K=" + e.bulk : ""});
          } else if(info && info.hops === 2){
            txt = "R2"; cls = "r2dim";
            tip += t("tip_no_dir_2h", {via: info.viaLabel, rtt: info.rttMs.toFixed(1)});
          } else if(info && info.hops === 3){
            txt = "R3"; cls = "r3dim";
            tip += t("tip_no_dir_3h", {via: info.viaLabel, rtt: info.rttMs.toFixed(1)});
          } else {
            txt = "✕"; cls = "h0";
            tip += t("tip_unreach_full");
          }
        } else if(matMode === "hops"){
          if(info){
            cls = hopCellClass(info);
            if(effBulkState === "cut" || effBulkState === "fail"){
              cls = "hcut";
              txt = effBulkState === "cut" ? "16K!" : "BLK!";
              tip += t("tip_bulk_prefix", {
                st: effBulkState,
                detail: selfBulk ? t("tip_bulk_local", {recv: (selfBulk.recvBytes/1024).toFixed(1), sent: (selfBulk.sentBytes/1024).toFixed(1), contig: (selfBulk.maxContigBytes/1024).toFixed(1)}) : t("tip_bulk_map"),
                via: info.viaLabel
              });
            } else if(info.hops === 0){
              txt = "✕";
              tip += t("tip_unreach_full");
            } else if(info.hops === 1){
              txt = (info.lossPct > 20 ? "1" : "1") + t("hop_short") + (info.lossPct > 20 ? "!" : "");
              tip += t("tip_1h", {via: info.viaLabel, rtt: info.rttMs.toFixed(1), loss: info.lossPct > 0 ? t("tip_loss_part", {loss: info.lossPct.toFixed(0)}) : "", bulk: effBulkState ? " 32K=" + effBulkState : ""});
            } else if(info.hops === 2){
              txt = "2" + t("hop_short") + (info.directLossyDetour ? "*" : (info.measured ? "" : "~"));
              tip += t("tip_2h", {via: info.viaLabel, tild: info.measured ? "" : "~", rtt: info.rttMs.toFixed(1), bulk: effBulkState ? " 32K=" + effBulkState : ""});
            } else {
              txt = "3" + t("hop_short") + (info.measured ? "" : "~");
              tip += t("tip_3h", {via: info.viaLabel, tild: info.measured ? "" : "~", rtt: info.rttMs.toFixed(1), bulk: effBulkState ? " 32K=" + effBulkState : ""});
            }
          }
        } else {
          if(info && info.hops > 0){
            cls = info.hops === 1 ? (info.lossPct > 20 ? "r" : (info.rttMs <= 12 ? "g1" : (info.rttMs <= 35 ? "g2" : "y"))) : (info.hops === 2 ? (info.directLossyDetour ? "h2w" : "h2") : "h3");
            const sup = info.hops === 1 ? "" : (info.hops === 2 ? "²" : "³");
            txt = (info.measured ? "" : "~") + (info.rttMs < 10 ? info.rttMs.toFixed(1) : info.rttMs.toFixed(0)) + sup;
            tip += t("tip_eff", {h: info.hops, via: info.viaLabel, rtt: info.rttMs.toFixed(1)});
          } else {
            cls = "h0"; txt = "✕"; tip += t("tip_unreach_short");
          }
        }
        const isSelCell = selectedPair && selectedPair.from === r.origin && selectedPair.to === c.origin;
        const td = el("td", {class:"m " + cls + (isSelCell ? " sel-cell" : ""), title:tip}, txt);
        td.addEventListener("mouseenter", ()=>{
          tr.classList.add("hl-row");
          colHeaders[ci].classList.add("hl-col");
          for(let k = 0; k < cellGrid.length; k++) cellGrid[k][ci]?.classList.add("hl-rc");
        });
        td.addEventListener("mouseleave", ()=>{
          tr.classList.remove("hl-row");
          colHeaders[ci].classList.remove("hl-col");
          for(let k = 0; k < cellGrid.length; k++) cellGrid[k][ci]?.classList.remove("hl-rc");
        });
        td.addEventListener("click", ()=>{
          selected = null;
          selectedPair = (selectedPair && selectedPair.from === r.origin && selectedPair.to === c.origin) ? null : {from:r.origin, to:c.origin};
          if(selectedPair) showPairDetail(r.origin, c.origin);
          else showNodeDetail(null, model.byOrigin);
          renderGraph(lastMap);
          renderMatrix(lastMap);
        });
        rowCells.push(td);
        tr.appendChild(td);
      }
      cellGrid.push(rowCells);
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);

    const legend = document.getElementById("matLegend");
    legend.textContent = "";
    const addLeg = (bg, label) => {
      const sp = el("span", {});
      sp.appendChild(el("i", {class:"sw", style:"background:" + bg}));
      sp.appendChild(document.createTextNode(label));
      legend.appendChild(sp);
    };
    if(matMode === "hops"){
      document.getElementById("matMeta").textContent = t("mat_meta_hops", {
        h1: hopCounts[1], h2: hopCounts[2],
        pin: detouredDirect ? t("mat_meta_pin", {n: detouredDirect}) : "",
        h3: hopCounts[3], ok: bulkOk,
        bad: bulkBad ? t("mat_meta_bad", {n: bulkBad}) : "",
        h0: hopCounts[0]
      });
      addLeg("rgba(46,160,67,.45)", t("leg_1h_dir"));
      addLeg("rgba(88,166,255,.4)", t("leg_2h_meas"));
      addLeg("rgba(88,166,255,.2)", t("leg_2h_est"));
      addLeg("rgba(210,153,34,.45)", t("leg_2h_pin"));
      addLeg("rgba(163,113,247,.45)", t("leg_3h"));
      addLeg("rgba(240,136,62,.45)", t("leg_16k"));
      addLeg("rgba(248,81,73,.5)", t("leg_unreach"));
    } else if(matMode === "direct"){
      document.getElementById("matMeta").textContent = t("mat_meta_dir", {d: directCells, l: lossyCells, h0: hopCounts[0]});
      addLeg("rgba(46,160,67,.45)", t("leg_le12"));
      addLeg("rgba(46,160,67,.25)", t("leg_le35"));
      addLeg("rgba(210,153,34,.4)", t("leg_gt35"));
      addLeg("rgba(248,81,73,.45)", t("leg_loss20"));
      addLeg("rgba(88,166,255,.25)", t("leg_r2r3"));
      addLeg("rgba(248,81,73,.55)", t("leg_unreach"));
    } else {
      document.getElementById("matMeta").textContent = t("mat_meta_rtt", {h1: hopCounts[1], h2: hopCounts[2], h3: hopCounts[3], h0: hopCounts[0]});
      addLeg("rgba(46,160,67,.45)", t("leg_eff_1"));
      addLeg("rgba(88,166,255,.4)", t("leg_eff_2"));
      addLeg("rgba(163,113,247,.45)", t("leg_eff_3"));
      addLeg("rgba(248,81,73,.5)", t("leg_unreach"));
    }
  }

  function localBulkFor(peerIp){
    if(lastBulk && lastBulk.results){
      const found = lastBulk.results.find(x=>x.peer === peerIp);
      if(found && found.state && found.state !== "no_tunnel") return found;
    }
    if(lastStatus && lastStatus.peers){
      const p = lastStatus.peers.find(x=>(x.vpnAddrs||[]).includes(peerIp));
      if(p && p.bulk) return p.bulk;
    }
    return null;
  }

  function bulkBadge(b){
    if(!b) return el("span", {class:"badge b-idle"}, t("badge_pending"));
    if(b.state === "ok") return el("span", {class:"badge b-ok"}, t("badge_ok"));
    if(b.state === "cut") return el("span", {class:"badge b-cut"}, t("badge_cut", {k: (b.maxContigBytes/1024).toFixed(0)}));
    if(b.state === "no_tunnel") return el("span", {class:"badge b-idle"}, t("badge_no_tunnel"));
    return el("span", {class:"badge b-fail"}, t("badge_fail"));
  }

  function renderBulk(st, bulk){
    const tbl = document.getElementById("bulkTbl");
    const meta = document.getElementById("bulkMeta");
    tbl.textContent = "";
    const rows = [];
    if(bulk && bulk.results && bulk.results.length){
      meta.textContent = t("bulk_meta_sweep", {at: bulk.startedAt || "", ms: bulk.elapsedMs, ok: bulk.summary.ok, cut: bulk.summary.cut, fail: bulk.summary.fail, nt: bulk.summary.noTunnel});
      for(const r of bulk.results) rows.push(r);
    } else if(st && st.peers){
      const measured = st.peers.filter(p=>p.bulk);
      meta.textContent = measured.length
        ? t("bulk_meta_bg", {m: measured.length, tot: st.peers.length})
        : t("bulk_meta_prompt");
      for(const p of st.peers){
        const ip = (p.vpnAddrs||[])[0] || "";
        const b = p.bulk;
        const hops = p.pinnedChainNext ? 3 : (p.pinnedRelay || (p.path && p.path.startsWith("relay")) ? 2 : 1);
        const dp = (p.paths||[]).find(x=>x.via === "direct" && !x.chain && x.bulk);
        rows.push({
          peer: ip,
          activePath: p.path || "",
          hops: hops,
          state: b ? b.state : "",
          sentBytes: b ? b.sentBytes : 0,
          recvBytes: b ? b.recvBytes : 0,
          maxContigBytes: b ? b.maxContigBytes : 0,
          sentPackets: b ? b.sentPackets : 0,
          recvPackets: b ? b.recvPackets : 0,
          rttMs: b ? b.rttMs : 0,
          directBulk: dp ? dp.bulk : null,
          ageS: b ? b.ageS : -1
        });
      }
      rows.sort((a,b)=>ipNum(a.peer)-ipNum(b.peer));
    }
    if(!rows.length) return;
    const hdr = el("tr");
    ["th_peer","th_active_path","th_hops","th_delivered","th_pkts","th_contig","th_rtt","th_direct_32k","th_status"].forEach(k=>hdr.appendChild(el("th", {}, t(k))));
    tbl.appendChild(el("thead")).appendChild(hdr);
    const tb = tbl.appendChild(el("tbody"));
    for(const r of rows){
      const tr = el("tr");
      tr.appendChild(el("td", {}, nodeLabel(r.peer)));
      tr.appendChild(el("td", {}, r.activePath || ""));
      tr.appendChild(el("td", {}, r.hops ? r.hops + t("hop_short") : "✕"));
      tr.appendChild(el("td", {}, r.sentBytes ? ((r.recvBytes/1024).toFixed(1) + " / " + (r.sentBytes/1024).toFixed(1) + " " + t("kb_unit")) : "—"));
      tr.appendChild(el("td", {}, r.sentPackets ? (r.recvPackets + "/" + r.sentPackets) : "—"));
      tr.appendChild(el("td", {}, r.sentBytes ? ((r.maxContigBytes/1024).toFixed(1) + " " + t("kb_unit")) : "—"));
      tr.appendChild(el("td", {}, r.rttMs ? r.rttMs.toFixed(1) + t("ms_unit") : "—"));
      const dtd = el("td", {});
      if(r.directBulk){
        dtd.appendChild(bulkBadge(r.directBulk));
      } else {
        dtd.textContent = r.hops === 1 ? t("bulk_same") : "—";
      }
      tr.appendChild(dtd);
      const std = el("td", {});
      std.appendChild(bulkBadge(r.state ? r : null));
      tr.appendChild(std);
      tb.appendChild(tr);
    }
  }

  function renderLocal(st, map){
    const pt = document.getElementById("peersTbl");
    pt.textContent = "";
    const upMeta = document.getElementById("uplinkMeta");
    if(st && st.uplinks && st.uplinks.length){
      upMeta.textContent = st.uplinks.map(u=>u.name + "(" + u.local + (u.mark ? " " + u.mark : "") + ") obs=" + (u.observed||[]).join(",")).join(" | ");
    } else {
      upMeta.textContent = t("single_uplink");
    }
    if(st && st.peers){
      const hdr = el("tr");
      ["th_peer","th_path","th_rtt","th_loss","th_32k","th_remote","th_fwd"].forEach(k=>hdr.appendChild(el("th", {}, t(k))));
      pt.appendChild(el("thead")).appendChild(hdr);
      const tb = pt.appendChild(el("tbody"));
      for(const p of st.peers){
        const tr = el("tr");
        tr.appendChild(el("td", {}, (p.vpnAddrs||[]).map(nodeLabel).join(",")));
        tr.appendChild(el("td", {}, p.path + (p.uplink ? " u" + p.uplink : "")));
        tr.appendChild(el("td", {}, p.rttMs !== undefined ? p.rttMs.toFixed(1) : ""));
        tr.appendChild(el("td", {}, p.lossPct !== undefined ? p.lossPct.toFixed(0) + "%" : ""));
        const btd = el("td", {});
        btd.appendChild(bulkBadge(p.bulk));
        tr.appendChild(btd);
        tr.appendChild(el("td", {}, p.remote || ""));
        tr.appendChild(el("td", {}, (p.forwardingFor||[]).length ? String(p.forwardingFor.length) : ""));
        tb.appendChild(tr);
      }
    }

    const lt = document.getElementById("lhTbl");
    lt.textContent = "";
    if(st && st.lighthouses && st.lighthouses.length){
      const hdr = el("tr");
      ["th_lh","th_source","th_state","th_from","th_seen"].forEach(k=>hdr.appendChild(el("th", {}, t(k))));
      lt.appendChild(el("thead")).appendChild(hdr);
      const tb = lt.appendChild(el("tbody"));
      for(const l of st.lighthouses){
        const tr = el("tr");
        tr.appendChild(el("td", {}, l.vpn));
        tr.appendChild(el("td", {}, l.source));
        tr.appendChild(el("td", {}, l.state));
        tr.appendChild(el("td", {}, (l.from||[]).map(shortIp).join(",")));
        tr.appendChild(el("td", {}, l.lastSeenS >= 0 ? l.lastSeenS + t("s_unit") : t("never")));
        tb.appendChild(tr);
      }
    }

    const dt = document.getElementById("detTbl");
    dt.textContent = "";
    const dets = (map && map.detours) || [];
    document.getElementById("detMeta").textContent = t("detours_count", {n: dets.length});
    if(dets.length){
      const hdr = el("tr");
      ["th_target","th_via","th_cost_ms"].forEach(k=>hdr.appendChild(el("th", {}, t(k))));
      dt.appendChild(el("thead")).appendChild(hdr);
      const tb = dt.appendChild(el("tbody"));
      for(const d of dets){
        const tr = el("tr");
        tr.appendChild(el("td", {}, d.target));
        tr.appendChild(el("td", {}, d.chain ? d.relay + " -> " + d.chain : d.relay));
        tr.appendChild(el("td", {}, d.costMs.toFixed(1)));
        tb.appendChild(tr);
      }
    }
  }

  async function refresh(){
    try{
      const [sr, mr, br] = await Promise.all([
        fetch("/status.json", {cache:"no-store"}),
        fetch("/map.json", {cache:"no-store"}),
        fetch("/bulk-test", {cache:"no-store"})
      ]);
      lastStatus = sr.ok ? await sr.json() : null;
      lastMap = mr.ok ? await mr.json() : {rows:[], detours:[]};
      lastBulk = br.ok ? await br.json() : lastBulk;
      rebuildNames(lastStatus, lastMap);
      const rows = (lastMap && lastMap.rows ? lastMap.rows.slice() : []).sort((a,b)=>ipNum(a.origin)-ipNum(b.origin));
      lastModel = buildHopModel(rows);
      renderHeader(lastStatus);
      renderGraph(lastMap);
      renderMatrix(lastMap);
      renderBulk(lastStatus, lastBulk);
      renderLocal(lastStatus, lastMap);
      stampState = {kind:"updated", value: new Date().toLocaleTimeString()};
      renderStamp();
    }catch(err){
      stampState = {kind:"err", value: err.message};
      renderStamp();
    }
  }

  async function runBulkTest(){
    const btn = document.getElementById("bulkBtn");
    const meta = document.getElementById("bulkMeta");
    bulkTesting = true;
    btn.disabled = true;
    btn.textContent = t("btn_testing_32k");
    meta.textContent = t("bulk_sending");
    try{
      const resp = await fetch("/bulk-test", {method:"POST"});
      const data = await resp.json().catch(()=>({}));
      if(resp.status === 429){
        meta.textContent = t("bulk_cooldown", {s: data.retryAfterS || "a few"});
      } else if(resp.status === 409){
        meta.textContent = t("bulk_running");
      } else if(!resp.ok){
        meta.textContent = t("bulk_err", {err: data.error || resp.status});
      } else {
        lastBulk = data;
        await refresh();
      }
    }catch(err){
      meta.textContent = t("bulk_fail", {err: err.message});
    }finally{
      bulkTesting = false;
      btn.disabled = false;
      btn.textContent = t("btn_test_32k");
    }
  }

  document.getElementById("langSeg").addEventListener("click", (e)=>{
    const btn = e.target.closest("button[data-lang]");
    if(btn) applyLang(btn.getAttribute("data-lang"), true);
  });
  document.getElementById("bulkBtn").addEventListener("click", runBulkTest);
  document.getElementById("refreshBtn").addEventListener("click", refresh);
  document.getElementById("edgeFilter").addEventListener("change", ()=>renderGraph(lastMap));
  document.getElementById("matMode").addEventListener("click", (e)=>{
    const btn = e.target.closest("button[data-mode]");
    if(!btn) return;
    matMode = btn.getAttribute("data-mode");
    document.querySelectorAll("#matMode button").forEach(b=>b.classList.toggle("active", b === btn));
    if(lastMap) renderMatrix(lastMap);
  });
  document.getElementById("toggleAuto").addEventListener("click", (e)=>{
    auto = !auto;
    e.target.textContent = t(auto ? "btn_pause" : "btn_resume");
    if(auto) refresh();
  });
  applyLang(detectLang(), false);
  refresh();
  timer = setInterval(()=>{ if(auto) refresh(); }, 5000);
})();
</script>
</body>
</html>
`
