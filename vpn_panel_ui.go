package nebula

import "strings"

const vpnPanelTokenPlaceholder = "__NEBULA_VPN_PANEL_TOKEN__"

func renderVpnPanelHTML(csrfToken string) string {
	return strings.Replace(vpnPanelUIHTML, vpnPanelTokenPlaceholder, csrfToken, 1)
}

const vpnPanelUIHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="nebula-token" content="__NEBULA_VPN_PANEL_TOKEN__">
<title>Nebula VPN — Local Control Panel</title>
<style>
:root{--bg:#0f1419;--panel:#171f27;--panel2:#121920;--line:#26323e;--txt:#e6edf3;--muted:#8b949e;--ok:#2ea043;--warn:#d29922;--bad:#f85149;--accent:#58a6ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font:13px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{position:sticky;top:0;z-index:10;display:flex;flex-wrap:wrap;align-items:center;gap:8px;padding:12px 16px;background:var(--panel);border-bottom:1px solid var(--line)}
header h1{margin:0;font-size:15px;font-weight:600;white-space:nowrap}
.pill{display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:12px;font-size:12px;background:#222d38;color:var(--txt);white-space:nowrap;max-width:100%;overflow:hidden;text-overflow:ellipsis}
.pill.ok{background:rgba(46,160,67,.22);color:#7ee787}
.pill.warn{background:rgba(210,153,34,.22);color:#f2cc60}
.pill.bad{background:rgba(248,81,73,.25);color:#ff7b72}
.pill.info{background:rgba(88,166,255,.2);color:#a5d6ff}
.spacer{margin-left:auto}
.top-actions{display:flex;flex-wrap:wrap;align-items:center;gap:8px;max-width:100%}
.lang-switch{display:inline-flex;align-items:stretch;border:1px solid var(--line);border-radius:6px;overflow:hidden;background:#202b36}
.lang-switch button{border:0;border-radius:0;padding:4px 9px;font-size:12px;background:transparent;color:var(--muted);font-weight:600}
.lang-switch button+button{border-left:1px solid var(--line)}
.lang-switch button.active{background:rgba(88,166,255,.22);color:#fff}
button,input,select,textarea{background:#202b36;color:var(--txt);border:1px solid var(--line);border-radius:6px;padding:5px 10px;font:inherit;max-width:100%}
button{cursor:pointer;font-weight:500}
button:hover:not(:disabled){border-color:var(--accent)}
button:disabled{opacity:.5;cursor:not-allowed}
button.primary{background:rgba(88,166,255,.22);border-color:var(--accent);color:#fff}
button.on{background:rgba(46,160,67,.3);border-color:var(--ok);color:#aff5b4;font-weight:600}
button.warn{background:rgba(210,153,34,.22);border-color:var(--warn);color:#f2cc60;font-weight:600}
button.danger{background:rgba(248,81,73,.22);border-color:var(--bad);color:#ffa198}
button.sm{padding:2px 6px;font-size:12px}
#toast{position:fixed;right:18px;bottom:18px;z-index:50;max-width:min(420px,calc(100vw - 36px));padding:10px 14px;border-radius:8px;border:1px solid var(--line);background:var(--panel);display:none;box-shadow:0 8px 24px rgba(0,0,0,.45)}
#toast.err{border-color:var(--bad);color:#ffa198}
#toast.warn{border-color:var(--warn);color:#f2cc60}
#toast.ok{border-color:var(--ok);color:#aff5b4}
main{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:14px;padding:16px;max-width:1520px;margin:0 auto}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;display:flex;flex-direction:column;gap:10px;min-width:0}
.span-7{grid-column:span 7}.span-5{grid-column:span 5}.span-6{grid-column:span 6}.span-12{grid-column:span 12}
@media(max-width:1080px){.span-7,.span-5,.span-6{grid-column:span 12}}
.card h2{margin:0;font-size:14px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.sub{font-size:12px;color:var(--muted)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;max-width:100%}
.scroll{overflow:auto;max-height:320px;border:1px solid var(--line);border-radius:6px;background:var(--panel2);max-width:100%}
@media(max-width:720px){
  header{padding:10px 12px;gap:6px}
  .top-actions{width:100%}
  main{padding:10px;gap:10px}
  .card{padding:10px}
  button,input:not([type="checkbox"]):not([type="radio"]),select,.tabs button{min-height:44px}
  .check{min-height:44px}
  .row{align-items:stretch}
  .row > input:not([type="checkbox"]):not([type="radio"]),.row > select,.row > button{width:100%;min-width:0}
  #phoneQrBox{flex-direction:column;align-items:flex-start}
}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{padding:5px 6px;border-bottom:1px solid #1e2832;text-align:left;white-space:nowrap}
th{position:sticky;top:0;background:#161e26;color:var(--muted);font-weight:600;font-size:12px}
tr.active-row{background:rgba(46,160,67,.12)}
tr.blocked-row{opacity:.6}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;min-width:0}
.field{display:flex;flex-direction:column;gap:4px;flex:1;min-width:min(180px,100%)}
.field label{font-size:12px;color:var(--muted)}
textarea{min-height:60px;resize:vertical;width:100%}
.check{display:inline-flex;align-items:center;gap:6px;cursor:pointer;user-select:none}
.check input{margin:0}
.queue-item{display:flex;align-items:center;gap:6px;padding:5px 8px;background:var(--panel2);border:1px solid var(--line);border-radius:6px;min-width:0}
.queue-list{display:flex;flex-direction:column;gap:6px}
.tabs{display:flex;gap:6px;flex-wrap:wrap}
.tabs button.active{background:rgba(88,166,255,.22);border-color:var(--accent);color:#fff}
.kpi{display:flex;flex-wrap:wrap;gap:8px}
.empty{padding:14px;text-align:center;color:var(--muted)}
.actions{display:flex;gap:6px;align-items:center;flex-wrap:nowrap}
dialog{background:var(--panel);color:var(--txt);border:1px solid var(--line);border-radius:10px;padding:16px;width:min(400px,calc(100vw - 24px));max-width:100%;margin:auto;box-shadow:0 12px 36px rgba(0,0,0,.6)}
dialog::backdrop{background:rgba(0,0,0,.65)}
dialog h3{margin:0 0 6px;font-size:15px}
dialog .field-err{color:#ff7b72;font-size:12px;margin-top:6px;display:none}
#phoneQrImg{background:#fff;padding:16px;border-radius:10px;display:block;max-width:420px;width:100%;height:auto;cursor:zoom-in}
#phoneQrZoomDialog{width:fit-content;max-width:min(94vw,720px);padding:0;overflow:visible}
#phoneQrZoomDialog::backdrop{background:rgba(0,0,0,.78)}
.qr-zoom-body{padding:16px;display:flex;flex-direction:column;gap:10px}
#phoneQrZoomCard{background:#fff;padding:20px;border-radius:12px;display:flex;justify-content:center;align-items:center}
#phoneQrZoomImg{display:block;width:min(85vmin,640px);max-width:100%;height:auto}
</style>
</head>
<body>
<header>
  <h1>Nebula VPN</h1>
  <button id="vpnToggleBtn" class="primary" type="button">VPN: OFF</button>
  <button id="ksToggleBtn" type="button" data-tr-title="ks_title" title="Toggle fail-closed PF Killswitch">Killswitch: OFF</button>
  <span id="activeExitBadge" class="pill info">Active exit: —</span>
  <span id="gwBadge" class="pill">Physical GW: —</span>
  <div class="spacer"></div>
  <div class="top-actions">
    <span id="extIpRes" class="pill mono">External IP: —</span>
    <button id="extIpBtn" type="button" data-tr="ext_ip_btn">Check external IP</button>
    <span id="stamp" class="sub">loading…</span>
    <div id="langSwitch" class="lang-switch" role="group" data-tr-aria="lang_aria" aria-label="Language">
      <button type="button" data-lang="en" class="active" aria-pressed="true">EN</button>
      <button type="button" data-lang="ru" aria-pressed="false">RU</button>
    </div>
  </div>
</header>

<main>
  <section class="card span-7">
    <h2>
      <span data-tr="c1_title">1. Exit Nodes &amp; Active-Standby Queue</span>
      <span id="switchMeta" class="sub"></span>
    </h2>
    <div class="sub" data-tr="c1_sub">Strictly one active exit node (no ECMP); remaining queued exits act as warm standby.</div>
    <div class="scroll table-wrap">
      <table>
        <thead>
          <tr>
            <th data-tr="th_node">Node</th>
            <th data-tr="th_vpn_ip">VPN IP</th>
            <th data-tr="th_path">Path</th>
            <th data-tr="th_rtt">RTT</th>
            <th data-tr="th_loss">Loss</th>
            <th data-tr="th_bulk">Bulk</th>
            <th data-tr="th_status">Status</th>
            <th data-tr="th_actions">Actions</th>
          </tr>
        </thead>
        <tbody id="availExitsBody"><tr><td colspan="8" class="empty" data-tr="no_exits">No exit_nat nodes discovered</td></tr></tbody>
      </table>
    </div>
    <div class="row" style="align-items:flex-start">
      <div style="flex:1;min-width:min(260px,100%)">
        <div class="sub" style="margin-bottom:6px" data-tr="queue_hdr">Priority queue (top = primary):</div>
        <div id="queueList" class="queue-list"></div>
        <div class="row" style="margin-top:8px">
          <input id="customExitIp" class="mono" placeholder="10.100.0.1" style="flex:1;min-width:120px">
          <button id="addCustomExitBtn" type="button" data-tr="btn_add_ip">+ Add IP</button>
        </div>
      </div>
      <div style="min-width:min(220px,100%);display:flex;flex-direction:column;gap:8px">
        <label class="check"><input type="checkbox" id="autoFailover"> <span data-tr="chk_failover">Auto-failover</span></label>
        <label class="check"><input type="checkbox" id="autoFailback"> <span data-tr="chk_failback">Auto-failback</span></label>
        <button id="saveExitsBtn" class="primary" type="button" data-tr="btn_apply_queue">Apply queue</button>
      </div>
    </div>
  </section>

  <section class="card span-5">
    <h2>
      <span data-tr="c2_title">2. Protection &amp; Host OS Settings</span>
      <span id="osCapBadge" class="pill">OS: —</span>
    </h2>
    <label class="check"><input type="checkbox" id="optAlwaysOn"> <span data-tr="chk_always_on">Always-On (preserve Killswitch across restarts)</span></label>
    <label class="check"><input type="checkbox" id="optKillswitch"> <span data-tr="chk_killswitch">Block non-Nebula traffic (PF Killswitch)</span></label>
    <label class="check"><input type="checkbox" id="optBlockIPv6"> <span data-tr="chk_ipv6">Block IPv6</span></label>
    <label class="check"><input type="checkbox" id="optManageDNS"> <span data-tr="chk_manage_dns">Route DNS through VPN</span></label>
    <div class="field">
      <label for="optDNS" data-tr="lbl_dns">DNS servers (comma or newline separated)</label>
      <input id="optDNS" class="mono" placeholder="1.1.1.1, 8.8.8.8">
    </div>
    <div class="field">
      <label for="optBypass" data-tr="lbl_bypass">Bypass CIDRs — subnets bypassing VPN (comma or newline separated)</label>
      <textarea id="optBypass" class="mono" placeholder="192.168.0.0/24, 172.20.0.0/16"></textarea>
    </div>
    <div class="row">
      <button id="saveProtectBtn" class="primary" type="button" data-tr="btn_apply_protect">Apply protection</button>
      <span id="osDetail" class="sub"></span>
    </div>
    <div class="sub"><span data-tr="emg_reset">Emergency reset for Always-On Killswitch:</span> <span class="mono">sudo nebula -vpn-restore</span></div>
  </section>

  <section class="card span-6">
    <h2><span data-tr="c3_title">3. Split Routing</span><span class="sub" data-tr="c3_sub">Overrides default VPN mode by longest-prefix match (LPM)</span></h2>
    <div class="scroll table-wrap">
      <table>
        <thead><tr><th data-tr="th_cidr">CIDR</th><th data-tr="th_route">Route</th><th data-tr="th_comment">Comment</th><th></th></tr></thead>
        <tbody id="splitBody"><tr><td colspan="4" class="empty" data-tr="no_rules">No rules</td></tr></tbody>
      </table>
    </div>
    <div class="row">
      <input id="splitCidr" class="mono" placeholder="203.0.113.0/24" style="width:150px">
      <select id="splitMode">
        <option value="exit" data-tr="opt_via_exit">Via exit_nat</option>
        <option value="direct" data-tr="opt_direct">Direct (bypass VPN)</option>
      </select>
      <input id="splitVia" class="mono" data-tr-ph="ph_exit_ip" placeholder="exit_nat IP" style="width:140px">
      <input id="splitComment" data-tr-ph="ph_comment" placeholder="Comment" style="flex:1;min-width:120px">
      <button id="addSplitBtn" class="primary" type="button" data-tr="btn_add">Add</button>
    </div>
  </section>

  <section class="card span-6">
    <h2><span data-tr="c4_title">4. Channel Telemetry</span><span id="selfMeta" class="sub mono"></span></h2>
    <div class="kpi" id="peerSummary"></div>
    <div class="sub" data-tr="sub_uplinks">Uplinks (listen.uplinks):</div>
    <div class="scroll table-wrap" style="max-height:130px">
      <table>
        <thead><tr><th>#</th><th data-tr="th_name">Name</th><th data-tr="th_local">Local</th><th data-tr="th_mark">Mark</th><th data-tr="th_observed">Observed</th></tr></thead>
        <tbody id="uplinksBody"><tr><td colspan="5" class="empty" data-tr="no_uplinks">Single socket (uplinks not configured)</td></tr></tbody>
      </table>
    </div>
    <div class="sub" data-tr="sub_lhs">Lighthouses:</div>
    <div class="scroll table-wrap" style="max-height:130px">
      <table>
        <thead><tr><th data-tr="th_vpn_ip">VPN IP</th><th data-tr="th_source">Source</th><th data-tr="th_state">State</th><th data-tr="th_addrs">Addresses</th></tr></thead>
        <tbody id="lhBody"><tr><td colspan="4" class="empty" data-tr="no_lhs">No lighthouse data</td></tr></tbody>
      </table>
    </div>
    <div id="localExitNatBox" class="sub" style="display:none"></div>
  </section>

  <section class="card span-12">
    <h2>
      <span data-tr="c5_title">5. Direct Hosts</span>
      <div class="tabs">
        <button id="tabDirect" class="active" type="button" data-tr="tab_direct">Direct Nebula peers</button>
        <button id="tabRelayed" type="button" data-tr="tab_relayed">Relayed peers</button>
        <button id="tabBypass" type="button" data-tr="tab_bypass">Bypass subnets &amp; underlay</button>
      </div>
    </h2>
    <div id="paneDirect" class="scroll table-wrap">
      <table>
        <thead><tr><th data-tr="th_name">Name</th><th data-tr="th_vpn_ip">VPN IP</th><th data-tr="th_remote">Remote (underlay)</th><th data-tr="th_uplink">Uplink</th><th data-tr="th_rtt">RTT</th><th data-tr="th_loss">Loss</th><th data-tr="th_bulk">Bulk</th></tr></thead>
        <tbody id="directPeersBody"><tr><td colspan="7" class="empty" data-tr="no_direct">No direct peers</td></tr></tbody>
      </table>
    </div>
    <div id="paneRelayed" class="scroll table-wrap" style="display:none">
      <table>
        <thead><tr><th data-tr="th_name">Name</th><th data-tr="th_vpn_ip">VPN IP</th><th data-tr="th_relay_chain">Relay / chain</th><th data-tr="th_rtt">RTT</th><th data-tr="th_loss">Loss</th><th data-tr="th_bulk">Bulk</th></tr></thead>
        <tbody id="relayedPeersBody"><tr><td colspan="6" class="empty" data-tr="no_relayed">No relayed peers</td></tr></tbody>
      </table>
    </div>
    <div id="paneBypass" class="scroll table-wrap" style="display:none">
      <table>
        <thead><tr><th data-tr="th_cidr_ip">CIDR / IP</th><th data-tr="th_source">Source</th><th data-tr="th_note">Note</th></tr></thead>
        <tbody id="bypassRoutesBody"><tr><td colspan="3" class="empty" data-tr="empty_cell">Empty</td></tr></tbody>
      </table>
    </div>
  </section>

  <section class="card span-12" id="phonesCard" style="display:none">
    <h2>
      <span class="row" style="gap:8px">
        <span data-tr="c6_title">Phones (VPN)</span>
        <span id="phonesBadge" class="pill" data-tr="phones_active_0">0 active</span>
        <span id="phonesPoolBadge" class="pill mono" style="display:none"></span>
      </span>
      <span class="row" style="gap:6px">
        <button id="phonesSyncBtn" type="button" data-tr="btn_refresh">Refresh</button>
        <button id="killAllPhonesBtn" class="danger" type="button" data-tr="btn_kill_all_phones">Kill ALL Phones</button>
      </span>
    </h2>
    <div id="phoneIssueBar" class="row" style="display:none">
      <button id="issuePhoneBtn" class="primary" type="button" data-tr="btn_auth_phone">Authorize Phone</button>
    </div>
    <div id="phoneQrBox" class="row" style="display:none;align-items:flex-start;padding:10px;border:1px solid var(--line);border-radius:8px;background:var(--panel2);gap:14px">
      <img id="phoneQrImg" data-tr-alt="qr_alt" alt="Phone VPN QR" tabindex="0" role="button" data-tr-aria="qr_aria" aria-label="Enlarge Phone VPN QR code" data-tr-title="qr_title" title="Click to enlarge QR code">
      <div style="flex:1;min-width:min(260px,100%);display:flex;flex-direction:column;gap:8px">
        <div id="phoneQrMeta" class="mono"></div>
        <details>
          <summary style="cursor:pointer;color:var(--accent)" data-tr="qr_payload_sum">Bootstrap text payload (dabula1:...)</summary>
          <pre id="phoneQrText" class="mono" style="white-space:pre-wrap;word-break:break-all;margin:8px 0;padding:8px;background:#0b1015;border:1px solid var(--line);border-radius:6px;max-width:100%"></pre>
          <div class="row">
            <button id="copyPhoneQrBtn" class="sm" type="button" data-tr="btn_copy_payload">Copy payload</button>
            <button id="copyPhoneLinkBtn" class="sm" type="button" data-tr="btn_copy_link">Copy dabula:// link</button>
          </div>
        </details>
        <div class="row">
          <button id="enlargePhoneQrBtn" type="button" data-tr="btn_enlarge_qr">Enlarge QR</button>
          <button id="renamePhoneQrBtn" type="button" data-tr="btn_rename">Rename</button>
          <button id="hidePhoneQrBtn" type="button" data-tr="btn_hide_qr">Hide QR</button>
        </div>
      </div>
    </div>
    <div id="phoneIssuersBar" class="row" style="display:none;gap:6px"></div>
    <div class="scroll table-wrap">
      <table id="phonesTable">
        <thead>
          <tr>
            <th data-tr="th_name">Name</th>
            <th>IP</th>
            <th data-tr="th_issuer">Issuer</th>
            <th data-tr="th_status">Status</th>
            <th data-tr="th_created_exp">Created / Expires</th>
            <th data-tr="th_action">Action</th>
          </tr>
        </thead>
        <tbody id="phonesBody"><tr><td colspan="6" class="empty" data-tr="no_phones">No phones registered</td></tr></tbody>
      </table>
    </div>
  </section>

  <section class="card span-12" id="desktopImportCard">
    <details id="desktopImportDetails">
      <summary style="cursor:pointer;font-size:14px;font-weight:600" data-tr="c7_title">Import Desktop Profile (dabula1: / dabula://)</summary>
      <div style="display:flex;flex-direction:column;gap:10px;margin-top:10px">
        <div class="sub" data-tr-html="c7_hint_html">Paste a <span class="mono">dabula1:...</span> payload or <span class="mono">dabula://import?p=...</span> link, inspect the parsed endpoints, then confirm to save a <span class="mono">0600</span> YAML config.</div>
        <textarea id="desktopImportInput" class="mono" data-tr-ph="c7_input_ph" placeholder="dabula1:... or dabula://import?p=dabula1:..."></textarea>
        <div class="row">
          <input id="desktopImportName" class="mono" maxlength="48" data-tr-ph="c7_name_ph" placeholder="Optional profile name override (e.g. laptop-home)" style="flex:1;min-width:200px">
          <button id="desktopImportInspectBtn" class="primary" type="button" data-tr="btn_inspect">Inspect</button>
        </div>
        <div id="desktopImportErr" class="sub" style="color:#ff7b72;display:none" role="alert"></div>
        <div id="desktopImportPreview" style="display:none;flex-direction:column;gap:8px;padding:10px;border:1px solid var(--line);border-radius:8px;background:var(--panel2)">
          <div id="desktopImportSummary" class="mono" style="white-space:pre-wrap"></div>
          <pre id="desktopImportYaml" class="mono" style="max-height:220px;overflow:auto;margin:0;padding:8px;background:#0b1015;border:1px solid var(--line);border-radius:6px"></pre>
          <div class="row">
            <button id="desktopImportConfirmBtn" class="on" type="button" data-tr="btn_confirm_save">Confirm &amp; Save Config</button>
          </div>
          <div id="desktopImportSaved" class="mono sub" style="display:none;color:#7ee787;white-space:pre-wrap"></div>
        </div>
      </div>
    </details>
  </section>
</main>

<dialog id="phoneNameDialog" aria-labelledby="phoneNameDialogTitle">
  <form id="phoneNameForm" novalidate>
    <h3 id="phoneNameDialogTitle">Authorize Phone</h3>
    <div id="phoneNameDialogSub" class="sub" style="margin-bottom:10px"></div>
    <input id="phoneNameDialogInput" type="text" maxlength="48" autocomplete="off" data-tr-aria="phone_name_label" aria-label="Phone name" data-tr-ph="phone_name_ph" placeholder="e.g. Pixel 9, Work phone" style="width:100%;min-height:44px">
    <div id="phoneNameDialogErr" class="field-err" role="alert"></div>
    <div class="row" style="justify-content:flex-end;margin-top:14px">
      <button id="phoneNameCancelBtn" type="button" style="min-height:44px" data-tr="btn_cancel">Cancel</button>
      <button id="phoneNameSubmitBtn" class="primary" type="submit" style="min-height:44px">Authorize</button>
    </div>
  </form>
</dialog>

<dialog id="phoneQrZoomDialog" aria-labelledby="phoneQrZoomTitle">
  <div class="qr-zoom-body">
    <div class="row" style="justify-content:space-between;align-items:center">
      <h3 id="phoneQrZoomTitle" style="margin:0" data-tr="qr_zoom_title">Phone VPN QR</h3>
      <button id="phoneQrZoomCloseBtn" type="button" style="min-height:44px" data-tr="btn_close">Close</button>
    </div>
    <div id="phoneQrZoomMeta" class="sub mono"></div>
    <div id="phoneQrZoomCard">
      <img id="phoneQrZoomImg" data-tr-alt="qr_zoom_alt" alt="Enlarged Phone VPN QR">
    </div>
  </div>
</dialog>

<div id="toast"></div>

<script>
(() => {
  const token = document.querySelector('meta[name="nebula-token"]').content;
  let state = null;
  let draftExits = [];
  let queueDirty = false;
  let protectDirty = false;
  let activeTab = 'direct';
  let phonesEnabled = false;
  let phonesPollInFlight = false;
  let activePhoneQrFp = '';
  let activePhoneQrIssuerFp = '';
  let activePhoneQrRec = null;
  let phoneDialogState = null;
  let phoneDialogBusy = false;
  let phoneDialogSeq = 0;
  let phoneDialogErrKey = '';
  let desktopImportErrKey = '';
  let lastPhonesData = null;
  let lastExtIpState = { kind: 'idle', ip: '', ms: 0, err: '' };
  let lastStampState = { kind: 'loading', time: null, err: '' };
  let lastDesktopInspectRes = null;
  let lastDesktopSaveRes = null;

  const LANG_KEY = 'dabula_lang';
  const LOCALE_STRINGS = {
    en: {"doc_title":"Nebula VPN \u2014 Local Control Panel","vpn_on":"VPN: ON","vpn_off":"VPN: OFF","ks_title":"Toggle fail-closed PF Killswitch","ks_active":"Killswitch: ACTIVE","ks_on":"Killswitch: ON","ks_off":"Killswitch: OFF","active_exit_prefix":"Active exit: ","gw_prefix":"Physical GW: ","ext_ip_prefix":"External IP: ","ext_ip_checking":"Checking\u2026","ext_ip_btn":"Check external IP","err_prefix":"Error: ","stamp_loading":"loading\u2026","stamp_updated":"updated ","stamp_error":"error: ","lang_aria":"Language","c1_title":"1. Exit Nodes & Active-Standby Queue","c1_sub":"Strictly one active exit node (no ECMP); remaining queued exits act as warm standby.","last_switch":"Last switch: ","th_node":"Node","th_vpn_ip":"VPN IP","th_path":"Path","th_rtt":"RTT","th_loss":"Loss","th_bulk":"Bulk","th_status":"Status","th_actions":"Actions","no_exits":"No exit_nat nodes discovered","path_direct":"direct","path_relay":"relay ","path_tunnel":"tunnel","path_cold":"cold","unit_ms":" ms","tag_active":"active","tag_manual":"manual","tag_blocked":"blocked","tag_blocked_cfg":"blocked (config)","tag_unhealthy":"unhealthy","tag_low_mtu":"lowMTU","tag_map":"map","tag_ready":"ready","btn_select":"Select","btn_auto":"Auto","btn_queue":"+ Queue","btn_block":"Block","btn_unblock":"Unblock","btn_blocked_cfg":"Blocked (config)","title_blocked_cfg":"Blocked by config/control-plane policy","queue_hdr":"Priority queue (top = primary):","queue_empty":"Queue is empty \u2014 add a node from the table or by IP.","queue_primary":"Primary","queue_standby":"Standby #","btn_add_ip":"+ Add IP","chk_failover":"Auto-failover","chk_failback":"Auto-failback","btn_apply_queue":"Apply queue","c2_title":"2. Protection & Host OS Settings","os_mac":"OS: macOS PF/DNS","os_userspace":"OS: userspace only (no PF/DNS)","os_unknown":"OS: \u2014","chk_always_on":"Always-On (preserve Killswitch across restarts)","chk_killswitch":"Block non-Nebula traffic (PF Killswitch)","chk_ipv6":"Block IPv6","chk_manage_dns":"Route DNS through VPN","lbl_dns":"DNS servers (comma or newline separated)","lbl_bypass":"Bypass CIDRs \u2014 subnets bypassing VPN (comma or newline separated)","btn_apply_protect":"Apply protection","emg_reset":"Emergency reset for Always-On Killswitch:","c3_title":"3. Split Routing","c3_sub":"Overrides default VPN mode by longest-prefix match (LPM)","th_cidr":"CIDR","th_route":"Route","th_comment":"Comment","no_rules":"No rules","split_direct_badge":"Direct (bypass)","split_exit_prefix":"exit ","btn_delete":"Delete","opt_via_exit":"Via exit_nat","opt_direct":"Direct (bypass VPN)","ph_exit_ip":"exit_nat IP","ph_comment":"Comment","btn_add":"Add","c4_title":"4. Channel Telemetry","kpi_total":"Total peers: ","kpi_direct":"Direct: ","kpi_relayed":"Relayed: ","kpi_lossy":"Lossy: ","kpi_bulk_cut":"Bulk cut: ","sub_uplinks":"Uplinks (listen.uplinks):","th_name":"Name","th_local":"Local","th_mark":"Mark","th_observed":"Observed","no_uplinks":"Single socket (uplinks not configured)","sub_lhs":"Lighthouses:","th_source":"Source","th_state":"State","th_addrs":"Addresses","no_lhs":"No lighthouse data","local_exit_nat":"Local exit_nat:","c5_title":"5. Direct Hosts","tab_direct":"Direct Nebula peers","tab_relayed":"Relayed peers","tab_bypass":"Bypass subnets & underlay","th_remote":"Remote (underlay)","th_uplink":"Uplink","no_direct":"No direct peers","th_relay_chain":"Relay / chain","no_relayed":"No relayed peers","th_cidr_ip":"CIDR / IP","th_note":"Note","empty_cell":"Empty","src_bypass":"Bypass","src_split_direct":"Split direct","src_underlay_peer":"Nebula underlay peer","c6_title":"Phones (VPN)","phones_active_0":"0 active","pool_prefix":"Pool: ","btn_refresh":"Refresh","btn_kill_all_phones":"Kill ALL Phones","btn_auth_phone":"Authorize Phone","qr_alt":"Phone VPN QR","qr_aria":"Enlarge Phone VPN QR code","qr_title":"Click to enlarge QR code","qr_payload_sum":"Bootstrap text payload (dabula1:...)","btn_copy_payload":"Copy payload","btn_copy_link":"Copy dabula:// link","btn_enlarge_qr":"Enlarge QR","btn_rename":"Rename","btn_hide_qr":"Hide QR","active_issuers":"Active issuers:","kill_all_from":"Kill all from ","th_issuer":"Issuer","th_created_exp":"Created / Expires","th_action":"Action","no_phones":"No phones registered","st_revoked":"Revoked","st_expired":"Expired","st_online":"Online","st_active":"Active","expired_paren":" (expired)","btn_new_qr":"New QR","btn_kill":"Kill","dlg_auth_title":"Authorize Phone","dlg_auth_sub":"Enter a display name for this phone certificate.","dlg_auth_submit":"Authorize","dlg_ren_title":"Rename Phone","dlg_ren_sub":"Enter a new display name for this phone.","dlg_ren_submit":"Save name","phone_name_label":"Phone name","phone_name_ph":"e.g. Pixel 9, Work phone","btn_cancel":"Cancel","err_phone_name_req":"Phone name is required.","qr_zoom_title":"Phone VPN QR","btn_close":"Close","qr_zoom_alt":"Enlarged Phone VPN QR","phone_default_name":"phone","c7_title":"Import Desktop Profile (dabula1: / dabula://)","c7_hint_html":"Paste a <span class=\"mono\">dabula1:...</span> payload or <span class=\"mono\">dabula://import?p=...</span> link, inspect the parsed endpoints, then confirm to save a <span class=\"mono\">0600</span> YAML config.","c7_input_ph":"dabula1:... or dabula://import?p=dabula1:...","c7_name_ph":"Optional profile name override (e.g. laptop-home)","btn_inspect":"Inspect","btn_confirm_save":"Confirm & Save Config","err_paste_first":"Paste a dabula1: payload or dabula:// link first.","sum_name":"Name: ","sum_vpn_ip":"VPN IP: ","sum_cert_exp":"Cert Expires: ","sum_lhs":"Lighthouses: ","sum_exits":"Exits: ","sum_relays":"Relays: ","sum_none":"none","sum_saved":"Saved: ","sum_launch":"Launch: ","toast_vpn_on":"VPN enabled","toast_vpn_off_ks":"VPN disabled — Killswitch stays active until turned off explicitly","toast_vpn_off":"VPN disabled","toast_ks_on":"Killswitch enabled","toast_ks_off":"Killswitch disabled","toast_exit_sel":"Active exit: ","toast_exit_auto":"Active exit mode: Auto","toast_exit_blocked":"Exit blocked: ","toast_exit_unblocked":"Exit unblocked: ","toast_queue_ok":"Active-Standby queue applied","toast_protect_ok":"Protection settings applied","toast_split_add":"Split route added","toast_split_del":"Split route removed","toast_phones_err":"Phones load error: ","toast_phones_sync":"Phone registry sync requested","toast_phone_renamed":"Phone renamed: ","toast_phone_auth":"Phone authorized: ","toast_copy_err":"Copy failed: ","toast_payload_copied":"Bootstrap payload copied","toast_link_copied":"dabula:// link copied","toast_inspected":"Profile inspected (not saved yet)","toast_desktop_saved":"Desktop config saved: ","toast_new_qr":"New QR issued: ","toast_phone_revoked":"Phone revoked: ","toast_issuer_revoked":"Issuer revoked: ","toast_all_revoked":"All phones revoked","confirm_reissue":"Issue a new QR for \"{label}\" with the same IP & name and revoke the old QR?","confirm_kill_phone":"Revoke phone \"{label}\" immediately?","confirm_kill_issuer":"Kill ALL phones issued by \"{label}\"?","confirm_kill_all":"Kill ALL authorized phones across the mesh?","unit_h":"h","unit_d":"d","expired_at":"expired ({ts})","valid_until_tpl":"valid {n} {unit} (until {ts})"},
    ru: {"doc_title":"Nebula VPN \u2014 \u041b\u043e\u043a\u0430\u043b\u044c\u043d\u0430\u044f \u043f\u0430\u043d\u0435\u043b\u044c \u0443\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u0438\u044f","vpn_on":"VPN: \u0412\u041a\u041b","vpn_off":"VPN: \u0412\u042b\u041a\u041b","ks_title":"\u041f\u0435\u0440\u0435\u043a\u043b\u044e\u0447\u0438\u0442\u044c \u0431\u043b\u043e\u043a\u0438\u0440\u0443\u044e\u0449\u0438\u0439 PF Killswitch","ks_active":"Killswitch: \u0410\u041a\u0422\u0418\u0412\u0415\u041d","ks_on":"Killswitch: \u0412\u041a\u041b","ks_off":"Killswitch: \u0412\u042b\u041a\u041b","active_exit_prefix":"\u0410\u043a\u0442\u0438\u0432\u043d\u044b\u0439 \u0432\u044b\u0445\u043e\u0434: ","gw_prefix":"\u0424\u0438\u0437. \u0448\u043b\u044e\u0437: ","ext_ip_prefix":"\u0412\u043d\u0435\u0448\u043d\u0438\u0439 IP: ","ext_ip_checking":"\u041f\u0440\u043e\u0432\u0435\u0440\u043a\u0430\u2026","ext_ip_btn":"\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c \u0432\u043d\u0435\u0448\u043d\u0438\u0439 IP","err_prefix":"\u041e\u0448\u0438\u0431\u043a\u0430: ","stamp_loading":"\u0437\u0430\u0433\u0440\u0443\u0437\u043a\u0430\u2026","stamp_updated":"\u043e\u0431\u043d\u043e\u0432\u043b\u0435\u043d\u043e ","stamp_error":"\u043e\u0448\u0438\u0431\u043a\u0430: ","lang_aria":"\u042f\u0437\u044b\u043a \u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\u0430","c1_title":"1. \u0412\u044b\u0445\u043e\u0434\u043d\u044b\u0435 \u0443\u0437\u043b\u044b \u0438 \u043e\u0447\u0435\u0440\u0435\u0434\u044c \u0440\u0435\u0437\u0435\u0440\u0432\u0430","c1_sub":"\u0421\u0442\u0440\u043e\u0433\u043e \u043e\u0434\u0438\u043d \u0430\u043a\u0442\u0438\u0432\u043d\u044b\u0439 \u0432\u044b\u0445\u043e\u0434\u043d\u043e\u0439 \u0443\u0437\u0435\u043b (\u0431\u0435\u0437 ECMP); \u043e\u0441\u0442\u0430\u043b\u044c\u043d\u044b\u0435 \u0443\u0437\u043b\u044b \u0432 \u043e\u0447\u0435\u0440\u0435\u0434\u0438 \u0440\u0430\u0431\u043e\u0442\u0430\u044e\u0442 \u043a\u0430\u043a \u0433\u043e\u0440\u044f\u0447\u0438\u0439 \u0440\u0435\u0437\u0435\u0440\u0432.","last_switch":"\u041f\u043e\u0441\u043b\u0435\u0434\u043d\u0435\u0435 \u043f\u0435\u0440\u0435\u043a\u043b\u044e\u0447\u0435\u043d\u0438\u0435: ","th_node":"\u0423\u0437\u0435\u043b","th_vpn_ip":"VPN IP","th_path":"\u041f\u0443\u0442\u044c","th_rtt":"RTT","th_loss":"\u041f\u043e\u0442\u0435\u0440\u0438","th_bulk":"\u041f\u043e\u0442\u043e\u043a","th_status":"\u0421\u0442\u0430\u0442\u0443\u0441","th_actions":"\u0414\u0435\u0439\u0441\u0442\u0432\u0438\u044f","no_exits":"\u0423\u0437\u043b\u044b exit_nat \u043d\u0435 \u043e\u0431\u043d\u0430\u0440\u0443\u0436\u0435\u043d\u044b","path_direct":"\u043f\u0440\u044f\u043c\u043e\u0439","path_relay":"\u0440\u0435\u043b\u0435 ","path_tunnel":"\u0442\u0443\u043d\u043d\u0435\u043b\u044c","path_cold":"\u043e\u0436\u0438\u0434\u0430\u043d\u0438\u0435","unit_ms":" \u043c\u0441","tag_active":"\u0430\u043a\u0442\u0438\u0432\u0435\u043d","tag_manual":"\u0432\u0440\u0443\u0447\u043d\u0443\u044e","tag_blocked":"\u0437\u0430\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u043d","tag_blocked_cfg":"\u0437\u0430\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u043d (\u043a\u043e\u043d\u0444\u0438\u0433)","tag_unhealthy":"\u043d\u0435\u0434\u043e\u0441\u0442\u0443\u043f\u0435\u043d","tag_low_mtu":"\u043d\u0438\u0437\u043a\u0438\u0439 MTU","tag_map":"\u043a\u0430\u0440\u0442\u0430","tag_ready":"\u0433\u043e\u0442\u043e\u0432","btn_select":"\u0412\u044b\u0431\u0440\u0430\u0442\u044c","btn_auto":"\u0410\u0432\u0442\u043e","btn_queue":"+ \u0412 \u043e\u0447\u0435\u0440\u0435\u0434\u044c","btn_block":"\u0417\u0430\u0431\u043b\u043e\u043a.","btn_unblock":"\u0420\u0430\u0437\u0431\u043b\u043e\u043a.","btn_blocked_cfg":"\u0417\u0430\u0431\u043b\u043e\u043a. (\u043a\u043e\u043d\u0444\u0438\u0433)","title_blocked_cfg":"\u0417\u0430\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u043d\u043e \u043a\u043e\u043d\u0444\u0438\u0433\u0443\u0440\u0430\u0446\u0438\u0435\u0439 \u0438\u043b\u0438 \u043f\u043e\u043b\u0438\u0442\u0438\u043a\u043e\u0439 control-plane","queue_hdr":"\u041e\u0447\u0435\u0440\u0435\u0434\u044c \u043f\u0440\u0438\u043e\u0440\u0438\u0442\u0435\u0442\u0430 (\u0432\u0435\u0440\u0445\u043d\u0438\u0439 = \u043e\u0441\u043d\u043e\u0432\u043d\u043e\u0439):","queue_empty":"\u041e\u0447\u0435\u0440\u0435\u0434\u044c \u043f\u0443\u0441\u0442\u0430 \u2014 \u0434\u043e\u0431\u0430\u0432\u044c\u0442\u0435 \u0443\u0437\u0435\u043b \u0438\u0437 \u0442\u0430\u0431\u043b\u0438\u0446\u044b \u0438\u043b\u0438 \u043f\u043e IP.","queue_primary":"\u041e\u0441\u043d\u043e\u0432\u043d\u043e\u0439","queue_standby":"\u0420\u0435\u0437\u0435\u0440\u0432 #","btn_add_ip":"+ \u0414\u043e\u0431\u0430\u0432\u0438\u0442\u044c IP","chk_failover":"\u0410\u0432\u0442\u043e\u043f\u0435\u0440\u0435\u043a\u043b\u044e\u0447\u0435\u043d\u0438\u0435","chk_failback":"\u0410\u0432\u0442\u043e\u0432\u043e\u0437\u0432\u0440\u0430\u0442","btn_apply_queue":"\u041f\u0440\u0438\u043c\u0435\u043d\u0438\u0442\u044c \u043e\u0447\u0435\u0440\u0435\u0434\u044c","c2_title":"2. \u0417\u0430\u0449\u0438\u0442\u0430 \u0438 \u043d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438 \u041e\u0421","os_mac":"\u041e\u0421: macOS PF/DNS","os_userspace":"\u041e\u0421: \u0442\u043e\u043b\u044c\u043a\u043e userspace (\u0431\u0435\u0437 PF/DNS)","os_unknown":"\u041e\u0421: \u2014","chk_always_on":"Always-On (\u0441\u043e\u0445\u0440\u0430\u043d\u044f\u0442\u044c Killswitch \u043f\u0440\u0438 \u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0441\u043a\u0435)","chk_killswitch":"\u0411\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u0442\u044c \u0442\u0440\u0430\u0444\u0438\u043a \u0432\u043d\u0435 Nebula (PF Killswitch)","chk_ipv6":"\u0411\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u0442\u044c IPv6","chk_manage_dns":"\u041d\u0430\u043f\u0440\u0430\u0432\u043b\u044f\u0442\u044c DNS \u0447\u0435\u0440\u0435\u0437 VPN","lbl_dns":"DNS-\u0441\u0435\u0440\u0432\u0435\u0440\u044b (\u0447\u0435\u0440\u0435\u0437 \u0437\u0430\u043f\u044f\u0442\u0443\u044e \u0438\u043b\u0438 \u0441 \u043d\u043e\u0432\u043e\u0439 \u0441\u0442\u0440\u043e\u043a\u0438)","lbl_bypass":"\u0418\u0441\u043a\u043b\u044e\u0447\u0435\u043d\u0438\u044f CIDR \u2014 \u043f\u043e\u0434\u0441\u0435\u0442\u0438 \u0432 \u043e\u0431\u0445\u043e\u0434 VPN (\u0447\u0435\u0440\u0435\u0437 \u0437\u0430\u043f\u044f\u0442\u0443\u044e \u0438\u043b\u0438 \u0441 \u043d\u043e\u0432\u043e\u0439 \u0441\u0442\u0440\u043e\u043a\u0438)","btn_apply_protect":"\u041f\u0440\u0438\u043c\u0435\u043d\u0438\u0442\u044c \u0437\u0430\u0449\u0438\u0442\u0443","emg_reset":"\u0410\u0432\u0430\u0440\u0438\u0439\u043d\u044b\u0439 \u0441\u0431\u0440\u043e\u0441 Always-On Killswitch:","c3_title":"3. \u0420\u0430\u0437\u0434\u0435\u043b\u044c\u043d\u0430\u044f \u043c\u0430\u0440\u0448\u0440\u0443\u0442\u0438\u0437\u0430\u0446\u0438\u044f","c3_sub":"\u041f\u0435\u0440\u0435\u043e\u043f\u0440\u0435\u0434\u0435\u043b\u044f\u0435\u0442 \u0440\u0435\u0436\u0438\u043c VPN \u043f\u043e \u043f\u0440\u0438\u043d\u0446\u0438\u043f\u0443 \u0434\u043b\u0438\u043d\u043d\u0435\u0439\u0448\u0435\u0433\u043e \u043f\u0440\u0435\u0444\u0438\u043a\u0441\u0430 (LPM)","th_cidr":"CIDR","th_route":"\u041c\u0430\u0440\u0448\u0440\u0443\u0442","th_comment":"\u041a\u043e\u043c\u043c\u0435\u043d\u0442\u0430\u0440\u0438\u0439","no_rules":"\u041d\u0435\u0442 \u043f\u0440\u0430\u0432\u0438\u043b","split_direct_badge":"\u041d\u0430\u043f\u0440\u044f\u043c\u0443\u044e (\u043e\u0431\u0445\u043e\u0434)","split_exit_prefix":"\u0432\u044b\u0445\u043e\u0434 ","btn_delete":"\u0423\u0434\u0430\u043b\u0438\u0442\u044c","opt_via_exit":"\u0427\u0435\u0440\u0435\u0437 exit_nat","opt_direct":"\u041d\u0430\u043f\u0440\u044f\u043c\u0443\u044e (\u0432 \u043e\u0431\u0445\u043e\u0434 VPN)","ph_exit_ip":"IP exit_nat","ph_comment":"\u041a\u043e\u043c\u043c\u0435\u043d\u0442\u0430\u0440\u0438\u0439","btn_add":"\u0414\u043e\u0431\u0430\u0432\u0438\u0442\u044c","c4_title":"4. \u0422\u0435\u043b\u0435\u043c\u0435\u0442\u0440\u0438\u044f \u043a\u0430\u043d\u0430\u043b\u043e\u0432","kpi_total":"\u0412\u0441\u0435\u0433\u043e \u043f\u0438\u0440\u043e\u0432: ","kpi_direct":"\u041f\u0440\u044f\u043c\u044b\u0445: ","kpi_relayed":"\u0427\u0435\u0440\u0435\u0437 \u0440\u0435\u043b\u0435: ","kpi_lossy":"\u0421 \u043f\u043e\u0442\u0435\u0440\u044f\u043c\u0438: ","kpi_bulk_cut":"\u041e\u0433\u0440\u0430\u043d\u0438\u0447\u0435\u043d\u043e (bulk): ","sub_uplinks":"\u0410\u043f\u043b\u0438\u043d\u043a\u0438 (listen.uplinks):","th_name":"\u0418\u043c\u044f","th_local":"\u041b\u043e\u043a\u0430\u043b\u044c\u043d\u044b\u0439","th_mark":"\u041c\u0435\u0442\u043a\u0430","th_observed":"\u041d\u0430\u0431\u043b\u044e\u0434\u0430\u0435\u043c\u044b\u0439","no_uplinks":"\u041e\u0434\u0438\u043d \u0441\u043e\u043a\u0435\u0442 (\u0430\u043f\u043b\u0438\u043d\u043a\u0438 \u043d\u0435 \u043d\u0430\u0441\u0442\u0440\u043e\u0435\u043d\u044b)","sub_lhs":"\u041c\u0430\u044f\u043a\u0438 (Lighthouses):","th_source":"\u0418\u0441\u0442\u043e\u0447\u043d\u0438\u043a","th_state":"\u0421\u043e\u0441\u0442\u043e\u044f\u043d\u0438\u0435","th_addrs":"\u0410\u0434\u0440\u0435\u0441\u0430","no_lhs":"\u041d\u0435\u0442 \u0434\u0430\u043d\u043d\u044b\u0445 \u043e \u043c\u0430\u044f\u043a\u0430\u0445","local_exit_nat":"\u041b\u043e\u043a\u0430\u043b\u044c\u043d\u044b\u0439 exit_nat:","c5_title":"5. \u041f\u0440\u044f\u043c\u044b\u0435 \u0445\u043e\u0441\u0442\u044b","tab_direct":"\u041f\u0440\u044f\u043c\u044b\u0435 \u043f\u0438\u0440\u044b Nebula","tab_relayed":"\u041f\u0438\u0440\u044b \u0447\u0435\u0440\u0435\u0437 \u0440\u0435\u043b\u0435","tab_bypass":"\u041f\u043e\u0434\u0441\u0435\u0442\u0438 \u043e\u0431\u0445\u043e\u0434\u0430 \u0438 underlay","th_remote":"\u0423\u0434\u0430\u043b\u0451\u043d\u043d\u044b\u0439 (underlay)","th_uplink":"\u0410\u043f\u043b\u0438\u043d\u043a","no_direct":"\u041d\u0435\u0442 \u043f\u0440\u044f\u043c\u044b\u0445 \u043f\u0438\u0440\u043e\u0432","th_relay_chain":"\u0420\u0435\u043b\u0435 / \u0446\u0435\u043f\u043e\u0447\u043a\u0430","no_relayed":"\u041d\u0435\u0442 \u043f\u0438\u0440\u043e\u0432 \u0447\u0435\u0440\u0435\u0437 \u0440\u0435\u043b\u0435","th_cidr_ip":"CIDR / IP","th_note":"\u041f\u0440\u0438\u043c\u0435\u0447\u0430\u043d\u0438\u0435","empty_cell":"\u041f\u0443\u0441\u0442\u043e","src_bypass":"\u041e\u0431\u0445\u043e\u0434","src_split_direct":"\u0420\u0430\u0437\u0434\u0435\u043b\u044c\u043d\u044b\u0439 \u043f\u0440\u044f\u043c\u043e\u0439","src_underlay_peer":"Underlay-\u043f\u0438\u0440 Nebula","c6_title":"\u0422\u0435\u043b\u0435\u0444\u043e\u043d\u044b (VPN)","phones_active_0":"0 \u0430\u043a\u0442\u0438\u0432\u043d\u044b\u0445","pool_prefix":"\u041f\u0443\u043b: ","btn_refresh":"\u041e\u0431\u043d\u043e\u0432\u0438\u0442\u044c","btn_kill_all_phones":"\u041e\u0442\u043e\u0437\u0432\u0430\u0442\u044c \u0412\u0421\u0415 \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u044b","btn_auth_phone":"\u0410\u0432\u0442\u043e\u0440\u0438\u0437\u043e\u0432\u0430\u0442\u044c \u0442\u0435\u043b\u0435\u0444\u043e\u043d","qr_alt":"QR-\u043a\u043e\u0434 VPN \u0434\u043b\u044f \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u0430","qr_aria":"\u0423\u0432\u0435\u043b\u0438\u0447\u0438\u0442\u044c QR-\u043a\u043e\u0434 VPN \u0434\u043b\u044f \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u0430","qr_title":"\u041d\u0430\u0436\u043c\u0438\u0442\u0435, \u0447\u0442\u043e\u0431\u044b \u0443\u0432\u0435\u043b\u0438\u0447\u0438\u0442\u044c QR-\u043a\u043e\u0434","qr_payload_sum":"\u0422\u0435\u043a\u0441\u0442\u043e\u0432\u044b\u0439 \u043f\u0440\u043e\u0444\u0438\u043b\u044c (dabula1:...)","btn_copy_payload":"\u041a\u043e\u043f\u0438\u0440\u043e\u0432\u0430\u0442\u044c \u043f\u0440\u043e\u0444\u0438\u043b\u044c","btn_copy_link":"\u041a\u043e\u043f\u0438\u0440\u043e\u0432\u0430\u0442\u044c \u0441\u0441\u044b\u043b\u043a\u0443 dabula://","btn_enlarge_qr":"\u0423\u0432\u0435\u043b\u0438\u0447\u0438\u0442\u044c QR","btn_rename":"\u041f\u0435\u0440\u0435\u0438\u043c\u0435\u043d\u043e\u0432\u0430\u0442\u044c","btn_hide_qr":"\u0421\u043a\u0440\u044b\u0442\u044c QR","active_issuers":"\u0410\u043a\u0442\u0438\u0432\u043d\u044b\u0435 \u0438\u0437\u0434\u0430\u0442\u0435\u043b\u0438:","kill_all_from":"\u041e\u0442\u043e\u0437\u0432\u0430\u0442\u044c \u0432\u0441\u0435 \u043e\u0442 ","th_issuer":"\u0418\u0437\u0434\u0430\u0442\u0435\u043b\u044c","th_created_exp":"\u0421\u043e\u0437\u0434\u0430\u043d / \u0418\u0441\u0442\u0435\u043a\u0430\u0435\u0442","th_action":"\u0414\u0435\u0439\u0441\u0442\u0432\u0438\u0435","no_phones":"\u041d\u0435\u0442 \u0437\u0430\u0440\u0435\u0433\u0438\u0441\u0442\u0440\u0438\u0440\u043e\u0432\u0430\u043d\u043d\u044b\u0445 \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u043e\u0432","st_revoked":"\u041e\u0442\u043e\u0437\u0432\u0430\u043d","st_expired":"\u0418\u0441\u0442\u0451\u043a","st_online":"\u041e\u043d\u043b\u0430\u0439\u043d","st_active":"\u0410\u043a\u0442\u0438\u0432\u0435\u043d","expired_paren":" (\u0438\u0441\u0442\u0451\u043a)","btn_new_qr":"\u041d\u043e\u0432\u044b\u0439 QR","btn_kill":"\u041e\u0442\u043e\u0437\u0432\u0430\u0442\u044c","dlg_auth_title":"\u0410\u0432\u0442\u043e\u0440\u0438\u0437\u043e\u0432\u0430\u0442\u044c \u0442\u0435\u043b\u0435\u0444\u043e\u043d","dlg_auth_sub":"\u0412\u0432\u0435\u0434\u0438\u0442\u0435 \u043e\u0442\u043e\u0431\u0440\u0430\u0436\u0430\u0435\u043c\u043e\u0435 \u0438\u043c\u044f \u0434\u043b\u044f \u0441\u0435\u0440\u0442\u0438\u0444\u0438\u043a\u0430\u0442\u0430 \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u0430.","dlg_auth_submit":"\u0410\u0432\u0442\u043e\u0440\u0438\u0437\u043e\u0432\u0430\u0442\u044c","dlg_ren_title":"\u041f\u0435\u0440\u0435\u0438\u043c\u0435\u043d\u043e\u0432\u0430\u0442\u044c \u0442\u0435\u043b\u0435\u0444\u043e\u043d","dlg_ren_sub":"\u0412\u0432\u0435\u0434\u0438\u0442\u0435 \u043d\u043e\u0432\u043e\u0435 \u043e\u0442\u043e\u0431\u0440\u0430\u0436\u0430\u0435\u043c\u043e\u0435 \u0438\u043c\u044f \u0434\u043b\u044f \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u0430.","dlg_ren_submit":"\u0421\u043e\u0445\u0440\u0430\u043d\u0438\u0442\u044c \u0438\u043c\u044f","phone_name_label":"\u0418\u043c\u044f \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u0430","phone_name_ph":"\u043d\u0430\u043f\u0440. Pixel 9, \u0420\u0430\u0431\u043e\u0447\u0438\u0439 \u0442\u0435\u043b\u0435\u0444\u043e\u043d","btn_cancel":"\u041e\u0442\u043c\u0435\u043d\u0430","err_phone_name_req":"\u0423\u043a\u0430\u0436\u0438\u0442\u0435 \u0438\u043c\u044f \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u0430.","qr_zoom_title":"QR-\u043a\u043e\u0434 VPN \u0434\u043b\u044f \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u0430","btn_close":"\u0417\u0430\u043a\u0440\u044b\u0442\u044c","qr_zoom_alt":"\u0423\u0432\u0435\u043b\u0438\u0447\u0435\u043d\u043d\u044b\u0439 QR-\u043a\u043e\u0434 VPN \u0434\u043b\u044f \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u0430","phone_default_name":"\u0442\u0435\u043b\u0435\u0444\u043e\u043d","c7_title":"\u0418\u043c\u043f\u043e\u0440\u0442 \u0434\u0435\u0441\u043a\u0442\u043e\u043f\u043d\u043e\u0433\u043e \u043f\u0440\u043e\u0444\u0438\u043b\u044f (dabula1: / dabula://)","c7_hint_html":"\u0412\u0441\u0442\u0430\u0432\u044c\u0442\u0435 \u0441\u0442\u0440\u043e\u043a\u0443 <span class=\"mono\">dabula1:...</span> \u0438\u043b\u0438 \u0441\u0441\u044b\u043b\u043a\u0443 <span class=\"mono\">dabula://import?p=...</span>, \u043f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u0440\u0430\u0437\u043e\u0431\u0440\u0430\u043d\u043d\u044b\u0435 \u044d\u043d\u0434\u043f\u043e\u0438\u043d\u0442\u044b \u0438 \u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0434\u0438\u0442\u0435 \u0441\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u0438\u0435 \u043a\u043e\u043d\u0444\u0438\u0433\u0443\u0440\u0430\u0446\u0438\u0438 YAML \u0441 \u043f\u0440\u0430\u0432\u0430\u043c\u0438 <span class=\"mono\">0600</span>.","c7_input_ph":"dabula1:... \u0438\u043b\u0438 dabula://import?p=dabula1:...","c7_name_ph":"\u0418\u043c\u044f \u043f\u0440\u043e\u0444\u0438\u043b\u044f (\u043d\u0435\u043e\u0431\u044f\u0437\u0430\u0442\u0435\u043b\u044c\u043d\u043e, \u043d\u0430\u043f\u0440. laptop-home)","btn_inspect":"\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c","btn_confirm_save":"\u041f\u043e\u0434\u0442\u0432\u0435\u0440\u0434\u0438\u0442\u044c \u0438 \u0441\u043e\u0445\u0440\u0430\u043d\u0438\u0442\u044c","err_paste_first":"\u0421\u043d\u0430\u0447\u0430\u043b\u0430 \u0432\u0441\u0442\u0430\u0432\u044c\u0442\u0435 \u0441\u0442\u0440\u043e\u043a\u0443 dabula1: \u0438\u043b\u0438 \u0441\u0441\u044b\u043b\u043a\u0443 dabula://.","sum_name":"\u0418\u043c\u044f: ","sum_vpn_ip":"VPN IP: ","sum_cert_exp":"\u0421\u0435\u0440\u0442\u0438\u0444\u0438\u043a\u0430\u0442 \u0434\u043e: ","sum_lhs":"\u041c\u0430\u044f\u043a\u0438: ","sum_exits":"\u0412\u044b\u0445\u043e\u0434\u044b: ","sum_relays":"\u0420\u0435\u043b\u0435: ","sum_none":"\u043d\u0435\u0442","sum_saved":"\u0421\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e: ","sum_launch":"\u0417\u0430\u043f\u0443\u0441\u043a: ","toast_vpn_on":"VPN \u0432\u043a\u043b\u044e\u0447\u0451\u043d","toast_vpn_off_ks":"VPN \u043e\u0442\u043a\u043b\u044e\u0447\u0451\u043d \u2014 Killswitch \u043e\u0441\u0442\u0430\u0451\u0442\u0441\u044f \u0430\u043a\u0442\u0438\u0432\u043d\u044b\u043c, \u043f\u043e\u043a\u0430 \u0432\u044b \u043d\u0435 \u043e\u0442\u043a\u043b\u044e\u0447\u0438\u0442\u0435 \u0435\u0433\u043e \u044f\u0432\u043d\u043e","toast_vpn_off":"VPN \u043e\u0442\u043a\u043b\u044e\u0447\u0451\u043d","toast_ks_on":"Killswitch \u0432\u043a\u043b\u044e\u0447\u0451\u043d","toast_ks_off":"Killswitch \u043e\u0442\u043a\u043b\u044e\u0447\u0451\u043d","toast_exit_sel":"\u0410\u043a\u0442\u0438\u0432\u043d\u044b\u0439 \u0432\u044b\u0445\u043e\u0434: ","toast_exit_auto":"\u0420\u0435\u0436\u0438\u043c \u0432\u044b\u0431\u043e\u0440\u0430 \u0432\u044b\u0445\u043e\u0434\u0430: \u0410\u0432\u0442\u043e","toast_exit_blocked":"\u0412\u044b\u0445\u043e\u0434 \u0437\u0430\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u043d: ","toast_exit_unblocked":"\u0412\u044b\u0445\u043e\u0434 \u0440\u0430\u0437\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u043d: ","toast_queue_ok":"\u041e\u0447\u0435\u0440\u0435\u0434\u044c Active-Standby \u043f\u0440\u0438\u043c\u0435\u043d\u0435\u043d\u0430","toast_protect_ok":"\u041d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438 \u0437\u0430\u0449\u0438\u0442\u044b \u043f\u0440\u0438\u043c\u0435\u043d\u0435\u043d\u044b","toast_split_add":"\u041f\u0440\u0430\u0432\u0438\u043b\u043e \u043c\u0430\u0440\u0448\u0440\u0443\u0442\u0438\u0437\u0430\u0446\u0438\u0438 \u0434\u043e\u0431\u0430\u0432\u043b\u0435\u043d\u043e","toast_split_del":"\u041f\u0440\u0430\u0432\u0438\u043b\u043e \u043c\u0430\u0440\u0448\u0440\u0443\u0442\u0438\u0437\u0430\u0446\u0438\u0438 \u0443\u0434\u0430\u043b\u0435\u043d\u043e","toast_phones_err":"\u041e\u0448\u0438\u0431\u043a\u0430 \u0437\u0430\u0433\u0440\u0443\u0437\u043a\u0438 \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u043e\u0432: ","toast_phones_sync":"\u0417\u0430\u043f\u0440\u043e\u0448\u0435\u043d\u0430 \u0441\u0438\u043d\u0445\u0440\u043e\u043d\u0438\u0437\u0430\u0446\u0438\u044f \u0440\u0435\u0435\u0441\u0442\u0440\u0430 \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u043e\u0432","toast_phone_renamed":"\u0422\u0435\u043b\u0435\u0444\u043e\u043d \u043f\u0435\u0440\u0435\u0438\u043c\u0435\u043d\u043e\u0432\u0430\u043d: ","toast_phone_auth":"\u0422\u0435\u043b\u0435\u0444\u043e\u043d \u0430\u0432\u0442\u043e\u0440\u0438\u0437\u043e\u0432\u0430\u043d: ","toast_copy_err":"\u041e\u0448\u0438\u0431\u043a\u0430 \u043a\u043e\u043f\u0438\u0440\u043e\u0432\u0430\u043d\u0438\u044f: ","toast_payload_copied":"\u041f\u0440\u043e\u0444\u0438\u043b\u044c \u0441\u043a\u043e\u043f\u0438\u0440\u043e\u0432\u0430\u043d","toast_link_copied":"\u0421\u0441\u044b\u043b\u043a\u0430 dabula:// \u0441\u043a\u043e\u043f\u0438\u0440\u043e\u0432\u0430\u043d\u0430","toast_inspected":"\u041f\u0440\u043e\u0444\u0438\u043b\u044c \u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d (\u0435\u0449\u0451 \u043d\u0435 \u0441\u043e\u0445\u0440\u0430\u043d\u0451\u043d)","toast_desktop_saved":"\u041a\u043e\u043d\u0444\u0438\u0433\u0443\u0440\u0430\u0446\u0438\u044f \u0441\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u0430: ","toast_new_qr":"\u041d\u043e\u0432\u044b\u0439 QR-\u043a\u043e\u0434 \u0432\u044b\u043f\u0443\u0449\u0435\u043d: ","toast_phone_revoked":"\u0422\u0435\u043b\u0435\u0444\u043e\u043d \u043e\u0442\u043e\u0437\u0432\u0430\u043d: ","toast_issuer_revoked":"\u0418\u0437\u0434\u0430\u0442\u0435\u043b\u044c \u043e\u0442\u043e\u0437\u0432\u0430\u043d: ","toast_all_revoked":"\u0412\u0441\u0435 \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u044b \u043e\u0442\u043e\u0437\u0432\u0430\u043d\u044b","confirm_reissue":"\u0412\u044b\u043f\u0443\u0441\u0442\u0438\u0442\u044c \u043d\u043e\u0432\u044b\u0439 QR-\u043a\u043e\u0434 \u0434\u043b\u044f \u00ab{label}\u00bb \u0441 \u0442\u0435\u043c \u0436\u0435 IP \u0438 \u0438\u043c\u0435\u043d\u0435\u043c \u0438 \u043e\u0442\u043e\u0437\u0432\u0430\u0442\u044c \u0441\u0442\u0430\u0440\u044b\u0439 QR-\u043a\u043e\u0434?","confirm_kill_phone":"\u041d\u0435\u043c\u0435\u0434\u043b\u0435\u043d\u043d\u043e \u043e\u0442\u043e\u0437\u0432\u0430\u0442\u044c \u0442\u0435\u043b\u0435\u0444\u043e\u043d \u00ab{label}\u00bb?","confirm_kill_issuer":"\u041e\u0442\u043e\u0437\u0432\u0430\u0442\u044c \u0412\u0421\u0415 \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u044b, \u0432\u044b\u0434\u0430\u043d\u043d\u044b\u0435 \u00ab{label}\u00bb?","confirm_kill_all":"\u041e\u0442\u043e\u0437\u0432\u0430\u0442\u044c \u0412\u0421\u0415 \u0430\u0432\u0442\u043e\u0440\u0438\u0437\u043e\u0432\u0430\u043d\u043d\u044b\u0435 \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u044b \u0432\u043e \u0432\u0441\u0435\u0439 \u0441\u0435\u0442\u0438?","unit_h":"\u0447","unit_d":"\u0434","expired_at":"\u0438\u0441\u0442\u0451\u043a ({ts})","valid_until_tpl":"\u0434\u0435\u0439\u0441\u0442\u0432\u0443\u0435\u0442 {n} {unit} (\u0434\u043e {ts})"}
  };

  function detectInitialLang() {
    try {
      const p = new URLSearchParams(window.location.search).get('lang');
      if (p === 'ru' || p === 'en') return p;
    } catch (_) {}
    try {
      const s = localStorage.getItem(LANG_KEY);
      if (s === 'ru' || s === 'en') return s;
    } catch (_) {}
    return 'en';
  }
  let currentLang = detectInitialLang();

  function t(key, vars) {
    const pack = LOCALE_STRINGS[currentLang] || LOCALE_STRINGS.en;
    let s = (pack && pack[key] != null) ? pack[key] : (LOCALE_STRINGS.en[key] || key);
    if (vars) {
      for (const k in vars) {
        s = s.split('{' + k + '}').join(String(vars[k]));
      }
    }
    return s;
  }

  function ruPlural(n, one, few, many) {
    const abs = Math.abs(n) % 100;
    const n1 = abs % 10;
    if (abs > 10 && abs < 20) return many;
    if (n1 > 1 && n1 < 5) return few;
    if (n1 === 1) return one;
    return many;
  }

  function applyStaticTranslations() {
    document.documentElement.lang = currentLang;
    document.title = t('doc_title');
    document.querySelectorAll('#langSwitch button[data-lang]').forEach(b => {
      const active = b.getAttribute('data-lang') === currentLang;
      b.className = active ? 'active' : '';
      b.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    document.querySelectorAll('[data-tr]').forEach(el => {
      el.textContent = t(el.getAttribute('data-tr'));
    });
    document.querySelectorAll('[data-tr-html]').forEach(el => {
      el.innerHTML = t(el.getAttribute('data-tr-html'));
    });
    document.querySelectorAll('[data-tr-ph]').forEach(el => {
      if (el.id === 'splitVia' && state && state.exitClient && state.exitClient.activeExit) return;
      el.placeholder = t(el.getAttribute('data-tr-ph'));
    });
    document.querySelectorAll('[data-tr-title]').forEach(el => {
      el.title = t(el.getAttribute('data-tr-title'));
    });
    document.querySelectorAll('[data-tr-aria]').forEach(el => {
      el.setAttribute('aria-label', t(el.getAttribute('data-tr-aria')));
    });
    document.querySelectorAll('[data-tr-alt]').forEach(el => {
      el.setAttribute('alt', t(el.getAttribute('data-tr-alt')));
    });
  }

  function renderExtIp() {
    const el = $('extIpRes');
    if (lastExtIpState.kind === 'checking') {
      el.textContent = t('ext_ip_checking');
    } else if (lastExtIpState.kind === 'ok') {
      el.textContent = t('ext_ip_prefix') + lastExtIpState.ip + ' (' + lastExtIpState.ms + t('unit_ms') + ')';
    } else if (lastExtIpState.kind === 'err') {
      el.textContent = t('err_prefix') + lastExtIpState.err;
    } else {
      el.textContent = t('ext_ip_prefix') + '\u2014';
    }
  }

  function renderStamp() {
    const el = $('stamp');
    if (lastStampState.kind === 'loading') {
      el.textContent = t('stamp_loading');
    } else if (lastStampState.kind === 'updated') {
      const ts = lastStampState.time ? lastStampState.time.toLocaleTimeString(currentLang === 'ru' ? 'ru-RU' : undefined) : '';
      el.textContent = t('stamp_updated') + ts;
    } else {
      el.textContent = t('stamp_error') + (lastStampState.err || '');
    }
  }

  const $ = id => document.getElementById(id);
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

  function toast(msg, kind) {
    const el = $('toast');
    el.textContent = msg;
    el.className = kind || '';
    el.style.display = 'block';
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.style.display = 'none'; }, 4500);
  }

  async function api(method, path, body) {
    const opts = { method, headers: { 'X-Nebula-Token': token } };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    return data;
  }

  function splitList(text) {
    return text.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
  }

  function isEditing(ids) {
    const a = document.activeElement;
    return a && ids.includes(a.id);
  }

  function renderHeader(s) {
    const ec = (s.exitClient || {});
    const da = ec.default_action || (ec.defaultEnabled ? 'exit' : 'drop');
    const on = da === 'exit' || da === 'direct';
    const isDirect = da === 'direct';
    const btn = $('vpnToggleBtn');
    if (isDirect) {
      btn.textContent = t('vpn_direct') || 'Direct';
    } else {
      btn.textContent = on ? t('vpn_on') : t('vpn_off');
    }
    btn.className = on ? 'on' : 'primary';

    const ksBtn = $('ksToggleBtn');
    const os = s.osStatus || {};
    const ksOn = !!os.killswitchActive;
    ksBtn.textContent = ksOn ? t('ks_active') : (s.killswitch ? t('ks_on') : t('ks_off'));
    ksBtn.className = ksOn ? 'on' : (s.killswitch ? 'warn' : '');
    ksBtn.disabled = !os.killswitchSupported;

    const active = ec.activeExit || '\u2014';
    const actBadge = $('activeExitBadge');
    let badgeText = t('active_exit_prefix') + active;
    if (isDirect) {
      badgeText += ' (direct)';
    }
    if (ec.pending_sync) {
      badgeText += ' [' + (t('pending_sync') || 'pending_sync') + ']';
    }
    actBadge.textContent = badgeText;
    actBadge.className = 'pill ' + (on && (active !== '\u2014' || isDirect) ? 'ok' : 'info');

    const gw = os.activeGW || '\u2014';
    const ifc = os.activeIface ? ' (' + os.activeIface + ')' : '';
    $('gwBadge').textContent = t('gw_prefix') + gw + ifc;

    const selfBits = [s.selfName, s.self, s.tunDev].filter(Boolean);
    $('selfMeta').textContent = selfBits.join(' \u2022 ');
  }

  function renderExits(s) {
    const ec = s.exitClient || {};
    const meta = [];
    if (ec.lastSwitchReason) meta.push(t('last_switch') + ec.lastSwitchReason);
    if (ec.lastSwitchAt) meta.push(ec.lastSwitchAt);
    $('switchMeta').textContent = meta.join(' \u2022 ');

    const rows = ec.availableExits || [];
    const tbody = $('availExitsBody');
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty">' + esc(t('no_exits')) + '</td></tr>';
    } else {
      tbody.innerHTML = rows.map(r => {
        const path = r.direct ? (t('path_direct') + (r.uplink ? ' u' + r.uplink : '')) : (r.via ? t('path_relay') + r.via : (r.hasTunnel ? t('path_tunnel') : t('path_cold')));
        const rtt = r.rttMs ? r.rttMs + t('unit_ms') : '\u2014';
        const loss = r.hasTunnel ? (r.lossPct + '%') : '\u2014';
        const bulk = r.bulkState || '\u2014';
        const isManual = !!(ec.manualExit && r.vpnIp === ec.manualExit);
        const tags = [];
        if (r.active) tags.push('<span class="pill ok">' + esc(t('tag_active')) + '</span>');
        if (isManual) tags.push('<span class="pill info">' + esc(t('tag_manual')) + '</span>');
        if (r.blockedByConfig) tags.push('<span class="pill bad">' + esc(t('tag_blocked_cfg')) + '</span>');
        else if (r.blocked) tags.push('<span class="pill warn">' + esc(t('tag_blocked')) + '</span>');
        if (!r.healthy) tags.push('<span class="pill bad">' + esc(t('tag_unhealthy')) + '</span>');
        if (r.lowMtu) tags.push('<span class="pill warn">' + esc(t('tag_low_mtu')) + '</span>');
        if (r.discovered) tags.push('<span class="pill info">' + esc(t('tag_map')) + '</span>');
        const rowCls = [r.active ? 'active-row' : '', r.blocked ? 'blocked-row' : ''].filter(Boolean).join(' ');
        let acts = '<button class="sm primary" type="button" data-sel="' + esc(r.vpnIp) + '"' + (r.blocked ? ' disabled' : '') + '>' + esc(t('btn_select')) + '</button>';
        if (isManual) acts += ' <button class="sm" type="button" data-unpin="1">' + esc(t('btn_auto')) + '</button>';
        acts += ' <button class="sm" type="button" data-enq="' + esc(r.vpnIp) + '">' + esc(t('btn_queue')) + '</button>';
        if (r.blockedByConfig) {
          acts += ' <button class="sm" type="button" disabled title="' + esc(t('title_blocked_cfg')) + '">' + esc(t('btn_blocked_cfg')) + '</button>';
        } else if (r.blocked) {
          acts += ' <button class="sm" type="button" data-unblock="' + esc(r.vpnIp) + '">' + esc(t('btn_unblock')) + '</button>';
        } else {
          acts += ' <button class="sm danger" type="button" data-block="' + esc(r.vpnIp) + '">' + esc(t('btn_block')) + '</button>';
        }
        return '<tr class="' + rowCls + '">' +
          '<td>' + esc(r.name || '\u2014') + '</td>' +
          '<td class="mono">' + esc(r.vpnIp) + '</td>' +
          '<td class="mono">' + esc(path) + '</td>' +
          '<td class="mono">' + esc(rtt) + '</td>' +
          '<td class="mono">' + esc(loss) + '</td>' +
          '<td class="mono">' + esc(bulk) + '</td>' +
          '<td>' + (tags.join(' ') || '<span class="sub">' + esc(t('tag_ready')) + '</span>') + '</td>' +
          '<td class="actions">' + acts + '</td></tr>';
      }).join('');
    }

    if (!queueDirty) {
      draftExits = (ec.exits || []).slice();
      $('autoFailover').checked = !!ec.autoFailover;
      $('autoFailback').checked = !!ec.autoFailback;
    }
    renderQueue();
  }

  function renderQueue() {
    const box = $('queueList');
    if (!draftExits.length) {
      box.innerHTML = '<div class="sub">' + esc(t('queue_empty')) + '</div>';
      return;
    }
    box.innerHTML = draftExits.map((ip, i) =>
      '<div class="queue-item">' +
      '<span class="pill">' + esc(i === 0 ? t('queue_primary') : t('queue_standby') + i) + '</span>' +
      '<span class="mono" style="flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis">' + esc(ip) + '</span>' +
      '<button class="sm" type="button" data-up="' + i + '"' + (i === 0 ? ' disabled' : '') + '>\u2191</button>' +
      '<button class="sm" type="button" data-dn="' + i + '"' + (i === draftExits.length - 1 ? ' disabled' : '') + '>\u2193</button>' +
      '<button class="sm danger" type="button" data-rm="' + i + '">\u00d7</button>' +
      '</div>'
    ).join('');
  }

  function renderProtect(s) {
    const os = s.osStatus || {};
    const cap = $('osCapBadge');
    cap.textContent = os.supported ? t('os_mac') : t('os_userspace');
    cap.className = 'pill ' + (os.supported ? 'ok' : 'warn');

    $('optKillswitch').disabled = !os.killswitchSupported;
    $('optManageDNS').disabled = !os.dnsSupported;

    const details = [];
    if (os.activeService) details.push(os.activeService);
    if (os.dnsActive && os.appliedDNS && os.appliedDNS.length) details.push('DNS: ' + os.appliedDNS.join(', '));
    if (os.lastError) details.push(t('err_prefix') + os.lastError);
    $('osDetail').textContent = details.join(' \u2022 ');

    if (!protectDirty && !isEditing(['optAlwaysOn', 'optDNS', 'optBypass', 'optKillswitch', 'optBlockIPv6', 'optManageDNS'])) {
      $('optAlwaysOn').checked = !!s.alwaysOn;
      $('optKillswitch').checked = !!s.killswitch;
      $('optBlockIPv6').checked = !!s.blockIPv6;
      $('optManageDNS').checked = !!s.manageDNS;
      $('optDNS').value = (s.dnsServers || []).join(', ');
      $('optBypass').value = (s.bypassCIDRs || []).join(', ');
    }
  }

  function renderSplit(s) {
    const list = s.splitRoutes || [];
    const tbody = $('splitBody');
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty">' + esc(t('no_rules')) + '</td></tr>';
    } else {
      tbody.innerHTML = list.map((r, i) =>
        '<tr>' +
        '<td class="mono">' + esc(r.cidr) + '</td>' +
        '<td>' + (r.direct ? '<span class="pill warn">' + esc(t('split_direct_badge')) + '</span>' : '<span class="pill info mono">' + esc(t('split_exit_prefix')) + esc(r.via) + '</span>') + '</td>' +
        '<td>' + esc(r.comment || '') + '</td>' +
        '<td><button class="sm danger" type="button" data-del-split="' + i + '">' + esc(t('btn_delete')) + '</button></td>' +
        '</tr>'
      ).join('');
    }
    if (!isEditing(['splitVia']) && !$('splitVia').value) {
      $('splitVia').placeholder = (s.exitClient && s.exitClient.activeExit) ? s.exitClient.activeExit : t('ph_exit_ip');
    }
  }

  function renderChannels(s) {
    const ps = s.peerSummary || {};
    $('peerSummary').innerHTML =
      '<span class="pill">' + esc(t('kpi_total')) + (ps.total || 0) + '</span>' +
      '<span class="pill ok">' + esc(t('kpi_direct')) + (ps.direct || 0) + '</span>' +
      '<span class="pill info">' + esc(t('kpi_relayed')) + (ps.relayed || 0) + '</span>' +
      '<span class="pill ' + (ps.lossy ? 'warn' : '') + '">' + esc(t('kpi_lossy')) + (ps.lossy || 0) + '</span>' +
      '<span class="pill ' + (ps.bulkCut ? 'bad' : '') + '">' + esc(t('kpi_bulk_cut')) + (ps.bulkCut || 0) + '</span>';

    const ups = s.uplinks || [];
    $('uplinksBody').innerHTML = ups.length ? ups.map(u =>
      '<tr><td class="mono">' + u.index + '</td><td>' + esc(u.name) + '</td><td class="mono">' + esc(u.local) + '</td><td class="mono">' + esc(u.mark || '\u2014') + '</td><td class="mono">' + esc((u.observed || []).join(', ') || '\u2014') + '</td></tr>'
    ).join('') : '<tr><td colspan="5" class="empty">' + esc(t('no_uplinks')) + '</td></tr>';

    const lhs = s.lighthouses || [];
    $('lhBody').innerHTML = lhs.length ? lhs.map(l =>
      '<tr><td class="mono">' + esc(l.vpn) + '</td><td>' + esc(l.source) + '</td><td>' + esc(l.state) + '</td><td class="mono">' + esc((l.addrs || []).join(', ') || '\u2014') + '</td></tr>'
    ).join('') : '<tr><td colspan="4" class="empty">' + esc(t('no_lhs')) + '</td></tr>';

    const natBox = $('localExitNatBox');
    if (s.localExitNat && s.localExitNat.enabled) {
      const n = s.localExitNat;
      natBox.style.display = 'block';
      natBox.textContent = t('local_exit_nat') + ' MTU ' + n.mtu + ' \u2022 TCP: ' + n.tcpActive + ' \u2022 UDP: ' + n.udpActive + ' \u2022 RX/TX: ' + n.rxPackets + '/' + n.txPackets;
    } else {
      natBox.style.display = 'none';
    }
  }

  function renderDirectHosts(s) {
    const dp = s.directPeers || [];
    $('directPeersBody').innerHTML = dp.length ? dp.map(p =>
      '<tr><td>' + esc(p.name || '\u2014') + '</td><td class="mono">' + esc(p.vpnIP) + '</td><td class="mono">' + esc(p.remote || '\u2014') + '</td><td class="mono">' + (p.uplink || 0) + '</td><td class="mono">' + (p.rttMs != null ? p.rttMs + t('unit_ms') : '\u2014') + '</td><td class="mono">' + (p.lossPct != null ? p.lossPct + '%' : '\u2014') + '</td><td class="mono">' + esc(p.bulk || '\u2014') + '</td></tr>'
    ).join('') : '<tr><td colspan="7" class="empty">' + esc(t('no_direct')) + '</td></tr>';

    const rp = s.relayedPeers || [];
    $('relayedPeersBody').innerHTML = rp.length ? rp.map(p =>
      '<tr><td>' + esc(p.name || '\u2014') + '</td><td class="mono">' + esc(p.vpnIP) + '</td><td class="mono">' + esc((p.via || '\u2014') + (p.chain ? ' \u2192 ' + p.chain : '')) + '</td><td class="mono">' + (p.rttMs != null ? p.rttMs + t('unit_ms') : '\u2014') + '</td><td class="mono">' + (p.lossPct != null ? p.lossPct + '%' : '\u2014') + '</td><td class="mono">' + esc(p.bulk || '\u2014') + '</td></tr>'
    ).join('') : '<tr><td colspan="6" class="empty">' + esc(t('no_relayed')) + '</td></tr>';

    const srcName = { bypass: t('src_bypass'), split_direct: t('src_split_direct'), underlay_peer: t('src_underlay_peer') };
    const br = s.directBypassRoutes || [];
    $('bypassRoutesBody').innerHTML = br.length ? br.map(r =>
      '<tr><td class="mono">' + esc(r.cidr) + '</td><td>' + esc(srcName[r.source] || r.source) + '</td><td>' + esc(r.comment || '\u2014') + '</td></tr>'
    ).join('') : '<tr><td colspan="3" class="empty">' + esc(t('empty_cell')) + '</td></tr>';
  }

  function fmtTs(sec) {
    if (!sec) return '\u2014';
    const d = new Date(sec * 1000);
    const pad = n => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  }

  function fmtDurationShort(sec) {
    if (!sec || sec <= 0) return '0' + t('unit_h');
    if (sec < 86400) return Math.max(1, Math.round(sec / 3600)) + t('unit_h');
    return Math.max(1, Math.round(sec / 86400)) + t('unit_d');
  }

  function fmtValidUntil(expiresSec, createdSec) {
    if (!expiresSec) return '\u2014';
    const nowSec = Math.floor(Date.now() / 1000);
    const remSec = expiresSec - nowSec;
    if (remSec <= 0) {
      return t('expired_at', { ts: fmtTs(expiresSec) });
    }
    const spanSec = (createdSec && expiresSec > createdSec && remSec >= (expiresSec - createdSec) - 60)
      ? (expiresSec - createdSec)
      : remSec;
    if (spanSec < 86400) {
      const hrs = Math.max(1, Math.round(spanSec / 3600));
      const unit = currentLang === 'ru'
        ? ruPlural(hrs, '\u0447\u0430\u0441', '\u0447\u0430\u0441\u0430', '\u0447\u0430\u0441\u043e\u0432')
        : (hrs === 1 ? 'hour' : 'hours');
      return t('valid_until_tpl', { n: hrs, unit, ts: fmtTs(expiresSec) });
    }
    const days = Math.max(1, Math.round(spanSec / 86400));
    const unit = currentLang === 'ru'
      ? ruPlural(days, '\u0434\u0435\u043d\u044c', '\u0434\u043d\u044f', '\u0434\u043d\u0435\u0439')
      : (days === 1 ? 'day' : 'days');
    return t('valid_until_tpl', { n: days, unit, ts: fmtTs(expiresSec) });
  }

  function fmtPhonesBadge(activeCount, totalCount) {
    if (currentLang === 'ru') {
      const word = ruPlural(activeCount, '\u0430\u043a\u0442\u0438\u0432\u043d\u044b\u0439', '\u0430\u043a\u0442\u0438\u0432\u043d\u044b\u0445', '\u0430\u043a\u0442\u0438\u0432\u043d\u044b\u0445');
      return activeCount + ' ' + word + ' / ' + totalCount + ' \u0432\u0441\u0435\u0433\u043e';
    }
    return activeCount + ' active / ' + totalCount + ' total';
  }

  function renderPhoneQrMeta(rec) {
    if (!rec) {
      $('phoneQrMeta').textContent = '';
      return;
    }
    const name = rec.n || rec.name || t('phone_default_name');
    const ip = rec.ip || '\u2014';
    const ea = rec.ea || rec.expires_at || 0;
    const ca = rec.ca || rec.created_at || 0;
    $('phoneQrMeta').textContent = name + ' \u2022 ' + ip + ' \u2022 ' + fmtValidUntil(ea, ca);
  }

  function renderPhonesSummary(s) {
    const pv = s.phoneVpn;
    const enabled = !!(pv && pv.enabled);
    const wasEnabled = phonesEnabled;
    phonesEnabled = enabled;
    $('phonesCard').style.display = enabled ? '' : 'none';
    if (!enabled) {
      $('phoneIssueBar').style.display = 'none';
      return;
    }
    $('phoneIssueBar').style.display = pv.canIssue ? '' : 'none';
    if (!wasEnabled) {
      const badge = $('phonesBadge');
      badge.textContent = fmtPhonesBadge(pv.activeCount || 0, pv.totalCount || 0);
      badge.className = 'pill ' + (pv.activeCount ? 'ok' : '');
      const poolEl = $('phonesPoolBadge');
      if (pv.poolCidr) {
        poolEl.textContent = t('pool_prefix') + pv.poolCidr;
        poolEl.style.display = '';
      } else {
        poolEl.style.display = 'none';
      }
      refreshPhones();
    }
  }

  function renderPhonesData(d) {
    if (!d || !d.enabled) return;
    lastPhonesData = d;
    $('phoneIssueBar').style.display = d.canIssue ? '' : 'none';
    const list = d.phones || [];
    const activePhones = list.filter(p => p.active);
    const badge = $('phonesBadge');
    badge.textContent = fmtPhonesBadge(activePhones.length, list.length);
    badge.className = 'pill ' + (activePhones.length ? 'ok' : '');

    const poolEl = $('phonesPoolBadge');
    if (d.poolCidr) {
      poolEl.textContent = t('pool_prefix') + d.poolCidr;
      poolEl.style.display = '';
    } else {
      poolEl.style.display = 'none';
    }

    const issuers = new Map();
    for (const p of activePhones) {
      if (!p.issuer_fingerprint) continue;
      if (!issuers.has(p.issuer_fingerprint)) {
        issuers.set(p.issuer_fingerprint, p.issuer_name || p.issuer_fingerprint.slice(0, 8));
      }
    }
    const issuersBar = $('phoneIssuersBar');
    if (issuers.size > 0) {
      issuersBar.style.display = 'flex';
      issuersBar.innerHTML = '<span class="sub">' + esc(t('active_issuers')) + '</span> ' + Array.from(issuers.entries()).map(([fp, label]) =>
        '<button class="sm danger" type="button" data-kill-issuer="' + esc(fp) + '" data-issuer-label="' + esc(label) + '">' + esc(t('kill_all_from') + label) + '</button>'
      ).join('');
    } else {
      issuersBar.style.display = 'none';
      issuersBar.innerHTML = '';
    }

    if (activePhoneQrFp) {
      const shown = list.find(p => (p.fingerprint || '') === activePhoneQrFp);
      if (shown && shown.revoked) {
        clearPhoneQr();
      } else if (shown && activePhoneQrRec) {
        if ((shown.name || '') !== (activePhoneQrRec.n || activePhoneQrRec.name || '')) {
          activePhoneQrRec = Object.assign({}, activePhoneQrRec, { n: shown.name, name: shown.name });
        }
        renderPhoneQrMeta(activePhoneQrRec);
      }
    }

    const tbody = $('phonesBody');
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty">' + esc(t('no_phones')) + '</td></tr>';
      return;
    }
    const nowSec = Math.floor(Date.now() / 1000);
    tbody.innerHTML = list.map(p => {
      const fp = p.fingerprint || '';
      const issuer = p.issuer_name || (p.issuer_fingerprint ? p.issuer_fingerprint.slice(0, 8) : '\u2014');
      let statusHtml = '';
      if (p.revoked) {
        statusHtml = '<span class="pill bad">' + esc(t('st_revoked')) + '</span>';
      } else if (p.expired) {
        statusHtml = '<span class="pill warn">' + esc(t('st_expired')) + '</span>';
      } else if (p.online) {
        statusHtml = '<span class="pill ok">' + esc(t('st_online')) + '</span> <span class="pill info">' + esc(t('st_active')) + '</span>';
      } else {
        statusHtml = '<span class="pill info">' + esc(t('st_active')) + '</span>';
      }
      const isExpired = !!p.expired || (p.expires_at > 0 && p.expires_at <= nowSec);
      const durSuffix = isExpired ? t('expired_paren') : ((p.expires_at > 0 && p.created_at > 0 && p.expires_at > p.created_at) ? (' (' + fmtDurationShort(p.expires_at - p.created_at) + ')') : '');
      const dates = fmtTs(p.created_at) + ' \u2192 ' + fmtTs(p.expires_at) + durSuffix;
      const reissueBtn = (d.canIssue && !p.revoked && !p.expired) ? '<button class="sm" type="button" data-reissue-phone="' + esc(fp) + '" data-phone-label="' + esc(p.name || p.ip || fp.slice(0, 8)) + '">' + esc(t('btn_new_qr')) + '</button>' : '';
      const renameBtn = '<button class="sm" type="button" data-rename-phone="' + esc(fp) + '" data-phone-name="' + esc(p.name || '') + '"' + (p.revoked ? ' disabled' : '') + '>' + esc(t('btn_rename')) + '</button>';
      const killBtn = '<button class="sm danger" type="button" data-kill-phone="' + esc(fp) + '" data-phone-label="' + esc(p.name || p.ip || fp.slice(0, 8)) + '"' + (p.revoked ? ' disabled' : '') + '>' + esc(t('btn_kill')) + '</button>';
      return '<tr class="' + (p.online ? 'active-row' : '') + '">' +
        '<td>' + esc(p.name || '\u2014') + '</td>' +
        '<td class="mono">' + esc(p.ip || '\u2014') + '</td>' +
        '<td>' + esc(issuer) + '</td>' +
        '<td>' + statusHtml + '</td>' +
        '<td class="mono">' + esc(dates) + '</td>' +
        '<td><div class="actions">' + reissueBtn + renameBtn + killBtn + '</div></td>' +
        '</tr>';
    }).join('');
  }

  async function refreshPhones() {
    if (!phonesEnabled || phonesPollInFlight) return;
    phonesPollInFlight = true;
    try {
      const d = await api('GET', '/api/phones');
      renderPhonesData(d);
    } catch (e) {
      toast(t('toast_phones_err') + e.message, 'err');
    } finally {
      phonesPollInFlight = false;
    }
  }

  function clearPhoneQr() {
    closePhoneQrZoomDialog();
    activePhoneQrFp = '';
    activePhoneQrIssuerFp = '';
    activePhoneQrRec = null;
    $('phoneQrBox').style.display = 'none';
    $('phoneQrImg').removeAttribute('src');
    $('phoneQrZoomImg').removeAttribute('src');
    $('phoneQrMeta').textContent = '';
    $('phoneQrZoomMeta').textContent = '';
    $('phoneQrText').textContent = '';
  }

  function openPhoneQrZoomDialog() {
    const src = $('phoneQrImg').getAttribute('src') || '';
    if (!src) return;
    $('phoneQrZoomImg').src = src;
    $('phoneQrZoomMeta').textContent = $('phoneQrMeta').textContent || '';
    const dlg = $('phoneQrZoomDialog');
    if (dlg.showModal) {
      if (!dlg.open) dlg.showModal();
    } else {
      dlg.setAttribute('open', '');
    }
  }

  function closePhoneQrZoomDialog() {
    const dlg = $('phoneQrZoomDialog');
    if (!dlg) return;
    if (dlg.close) {
      if (dlg.open) dlg.close();
    } else {
      dlg.removeAttribute('open');
    }
  }

  function renderState(s) {
    renderHeader(s);
    renderExits(s);
    renderProtect(s);
    renderSplit(s);
    renderChannels(s);
    renderDirectHosts(s);
    renderPhonesSummary(s);
  }

  function renderAll(s) {
    state = s;
    renderState(s);
    lastStampState = { kind: 'updated', time: new Date(), err: '' };
    renderStamp();
  }

  async function refresh() {
    try {
      const s = await api('GET', '/api/state');
      renderAll(s);
    } catch (e) {
      lastStampState = { kind: 'error', time: null, err: e.message };
      renderStamp();
    }
  }

  $('vpnToggleBtn').onclick = async () => {
    if (!state) return;
    const ec = (state.exitClient || {});
    const da = ec.default_action || (ec.defaultEnabled ? 'exit' : 'drop');
    const nextOn = !(da === 'exit' || da === 'direct');
    const payload = { defaultAction: nextOn ? 'exit' : 'drop' };
    let submittedProtect = false;
    if (nextOn && protectDirty) {
      payload.alwaysOn = $('optAlwaysOn').checked;
      payload.killswitch = $('optKillswitch').checked;
      payload.blockIPv6 = $('optBlockIPv6').checked;
      payload.manageDNS = $('optManageDNS').checked;
      payload.dnsServers = splitList($('optDNS').value);
      payload.bypassCIDRs = splitList($('optBypass').value);
      submittedProtect = true;
    }
    try {
      const s = await api('POST', '/api/vpn', payload);
      if (submittedProtect) protectDirty = false;
      renderAll(s);
      if (nextOn) {
        toast(t('toast_vpn_on'), 'ok');
      } else if (s.killswitch) {
        toast(t('toast_vpn_off_ks'), 'warn');
      } else {
        toast(t('toast_vpn_off'), 'ok');
      }
    } catch (e) { toast(e.message, 'err'); }
  };

  $('ksToggleBtn').onclick = async () => {
    if (!state) return;
    const nextKS = !state.killswitch;
    try {
      const s = await api('POST', '/api/vpn', { killswitch: nextKS });
      if (protectDirty) {
        $('optKillswitch').checked = !!s.killswitch;
      }
      renderAll(s);
      toast(nextKS ? t('toast_ks_on') : t('toast_ks_off'), 'ok');
    } catch (e) { toast(e.message, 'err'); }
  };

  $('extIpBtn').onclick = async () => {
    const btn = $('extIpBtn');
    btn.disabled = true;
    lastExtIpState = { kind: 'checking', ip: '', ms: 0, err: '' };
    renderExtIp();
    try {
      const r = await api('POST', '/api/external-ip', {});
      if (r.ip) {
        lastExtIpState = { kind: 'ok', ip: r.ip, ms: r.elapsedMs, err: '' };
      } else {
        lastExtIpState = { kind: 'err', ip: '', ms: 0, err: r.error || '?' };
      }
      renderExtIp();
    } catch (e) {
      lastExtIpState = { kind: 'err', ip: '', ms: 0, err: e.message };
      renderExtIp();
    } finally { btn.disabled = false; }
  };

  $('availExitsBody').onclick = async e => {
    const btn = e.target.closest('button');
    if (!btn) return;
    const sel = btn.getAttribute('data-sel');
    if (sel) {
      try {
        const s = await api('POST', '/api/exit/select', { exit: sel });
        queueDirty = false;
        renderAll(s);
        toast(t('toast_exit_sel') + sel, 'ok');
      } catch (err) { toast(err.message, 'err'); }
      return;
    }
    if (btn.getAttribute('data-unpin')) {
      try {
        const s = await api('POST', '/api/exit/select', { exit: '' });
        queueDirty = false;
        renderAll(s);
        toast(t('toast_exit_auto'), 'ok');
      } catch (err) { toast(err.message, 'err'); }
      return;
    }
    const blk = btn.getAttribute('data-block');
    if (blk) {
      try {
        const s = await api('POST', '/api/exit/block', { exit: blk, blocked: true });
        queueDirty = false;
        renderAll(s);
        toast(t('toast_exit_blocked') + blk, 'ok');
      } catch (err) { toast(err.message, 'err'); }
      return;
    }
    const unblk = btn.getAttribute('data-unblock');
    if (unblk) {
      try {
        const s = await api('POST', '/api/exit/block', { exit: unblk, blocked: false });
        queueDirty = false;
        renderAll(s);
        toast(t('toast_exit_unblocked') + unblk, 'ok');
      } catch (err) { toast(err.message, 'err'); }
      return;
    }
    const enq = btn.getAttribute('data-enq');
    if (enq && !draftExits.includes(enq)) {
      draftExits.push(enq);
      queueDirty = true;
      renderQueue();
    }
  };

  $('queueList').onclick = e => {
    const up = e.target.getAttribute('data-up');
    const dn = e.target.getAttribute('data-dn');
    const rm = e.target.getAttribute('data-rm');
    if (up != null) { const i = +up; [draftExits[i-1], draftExits[i]] = [draftExits[i], draftExits[i-1]]; queueDirty = true; renderQueue(); }
    if (dn != null) { const i = +dn; [draftExits[i], draftExits[i+1]] = [draftExits[i+1], draftExits[i]]; queueDirty = true; renderQueue(); }
    if (rm != null) { draftExits.splice(+rm, 1); queueDirty = true; renderQueue(); }
  };

  $('addCustomExitBtn').onclick = () => {
    const ip = $('customExitIp').value.trim();
    if (!ip) return;
    if (!draftExits.includes(ip)) draftExits.push(ip);
    $('customExitIp').value = '';
    queueDirty = true;
    renderQueue();
  };

  $('autoFailover').onchange = $('autoFailback').onchange = () => { queueDirty = true; };

  $('saveExitsBtn').onclick = async () => {
    try {
      const s = await api('POST', '/api/vpn', {
        exits: draftExits,
        autoFailover: $('autoFailover').checked,
        autoFailback: $('autoFailback').checked
      });
      queueDirty = false;
      renderAll(s);
      toast(t('toast_queue_ok'), 'ok');
    } catch (e) { toast(e.message, 'err'); }
  };

  ['optAlwaysOn','optKillswitch','optBlockIPv6','optManageDNS','optDNS','optBypass'].forEach(id => {
    $(id).oninput = $(id).onchange = () => { protectDirty = true; };
  });

  $('saveProtectBtn').onclick = async () => {
    try {
      const s = await api('POST', '/api/vpn', {
        alwaysOn: $('optAlwaysOn').checked,
        killswitch: $('optKillswitch').checked,
        blockIPv6: $('optBlockIPv6').checked,
        manageDNS: $('optManageDNS').checked,
        dnsServers: splitList($('optDNS').value),
        bypassCIDRs: splitList($('optBypass').value)
      });
      protectDirty = false;
      renderAll(s);
      toast(t('toast_protect_ok'), 'ok');
    } catch (e) { toast(e.message, 'err'); }
  };

  $('splitMode').onchange = () => {
    $('splitVia').style.display = $('splitMode').value === 'direct' ? 'none' : '';
  };

  $('addSplitBtn').onclick = async () => {
    if (!state) return;
    const cidr = $('splitCidr').value.trim();
    const direct = $('splitMode').value === 'direct';
    const via = direct ? '' : ($('splitVia').value.trim() || (state.exitClient && state.exitClient.activeExit) || '');
    const comment = $('splitComment').value.trim();
    const next = (state.splitRoutes || []).map(r => ({ cidr: r.cidr, via: r.via || '', direct: !!r.direct, comment: r.comment || '' }));
    next.push({ cidr, via, direct, comment });
    try {
      const s = await api('POST', '/api/split', { splitRoutes: next });
      $('splitCidr').value = ''; $('splitComment').value = '';
      renderAll(s);
      toast(t('toast_split_add'), 'ok');
    } catch (e) { toast(e.message, 'err'); }
  };

  $('splitBody').onclick = async e => {
    const idx = e.target.getAttribute('data-del-split');
    if (idx == null || !state) return;
    const next = (state.splitRoutes || []).filter((_, i) => i !== +idx).map(r => ({ cidr: r.cidr, via: r.via || '', direct: !!r.direct, comment: r.comment || '' }));
    try {
      const s = await api('POST', '/api/split', { splitRoutes: next });
      renderAll(s);
      toast(t('toast_split_del'), 'ok');
    } catch (err) { toast(err.message, 'err'); }
  };

  function setTab(tName) {
    activeTab = tName;
    $('tabDirect').className = tName === 'direct' ? 'active' : '';
    $('tabRelayed').className = tName === 'relayed' ? 'active' : '';
    $('tabBypass').className = tName === 'bypass' ? 'active' : '';
    $('paneDirect').style.display = tName === 'direct' ? '' : 'none';
    $('paneRelayed').style.display = tName === 'relayed' ? '' : 'none';
    $('paneBypass').style.display = tName === 'bypass' ? '' : 'none';
  }
  $('tabDirect').onclick = () => setTab('direct');
  $('tabRelayed').onclick = () => setTab('relayed');
  $('tabBypass').onclick = () => setTab('bypass');

  $('phonesSyncBtn').onclick = async () => {
    const btn = $('phonesSyncBtn');
    btn.disabled = true;
    try {
      await api('POST', '/api/phones/sync', {});
      await refreshPhones();
      toast(t('toast_phones_sync'), 'ok');
    } catch (e) {
      toast(e.message, 'err');
    } finally {
      btn.disabled = false;
    }
  };

  function updatePhoneDialogCopy(mode) {
    if (mode === 'rename') {
      $('phoneNameDialogTitle').textContent = t('dlg_ren_title');
      $('phoneNameDialogSub').textContent = t('dlg_ren_sub');
      $('phoneNameSubmitBtn').textContent = t('dlg_ren_submit');
    } else {
      $('phoneNameDialogTitle').textContent = t('dlg_auth_title');
      $('phoneNameDialogSub').textContent = t('dlg_auth_sub');
      $('phoneNameSubmitBtn').textContent = t('dlg_auth_submit');
    }
  }

  function openPhoneNameDialog(mode, fp, currentName) {
    phoneDialogSeq++;
    phoneDialogBusy = false;
    phoneDialogErrKey = '';
    phoneDialogState = { mode, fp: fp || '' };
    const dlg = $('phoneNameDialog');
    const inp = $('phoneNameDialogInput');
    const errEl = $('phoneNameDialogErr');
    const cancelBtn = $('phoneNameCancelBtn');
    const submitBtn = $('phoneNameSubmitBtn');
    cancelBtn.disabled = false;
    submitBtn.disabled = false;
    errEl.textContent = '';
    errEl.style.display = 'none';
    updatePhoneDialogCopy(mode);
    inp.value = (mode === 'rename') ? (currentName || '') : '';
    if (dlg.showModal) {
      if (!dlg.open) dlg.showModal();
    } else {
      dlg.setAttribute('open', '');
    }
    inp.focus();
    if (mode === 'rename' && inp.value) inp.select();
  }

  function closePhoneNameDialog() {
    if (phoneDialogBusy) return;
    const dlg = $('phoneNameDialog');
    phoneDialogState = null;
    phoneDialogErrKey = '';
    if (dlg.close) {
      if (dlg.open) dlg.close();
    } else {
      dlg.removeAttribute('open');
    }
  }

  $('phoneNameCancelBtn').onclick = () => {
    if (!phoneDialogBusy) closePhoneNameDialog();
  };
  $('phoneNameDialog').addEventListener('cancel', e => {
    if (phoneDialogBusy) {
      e.preventDefault();
      return;
    }
    phoneDialogState = null;
    phoneDialogErrKey = '';
  });
  $('phoneNameDialogInput').oninput = () => {
    phoneDialogErrKey = '';
    $('phoneNameDialogErr').style.display = 'none';
  };

  $('issuePhoneBtn').onclick = () => openPhoneNameDialog('issue', '', '');

  $('renamePhoneQrBtn').onclick = () => {
    if (!activePhoneQrFp) return;
    const curName = activePhoneQrRec ? (activePhoneQrRec.n || activePhoneQrRec.name || '') : '';
    openPhoneNameDialog('rename', activePhoneQrFp, curName);
  };

  $('phoneNameForm').onsubmit = async e => {
    e.preventDefault();
    if (!phoneDialogState || phoneDialogBusy) return;
    const inp = $('phoneNameDialogInput');
    const errEl = $('phoneNameDialogErr');
    const cancelBtn = $('phoneNameCancelBtn');
    const submitBtn = $('phoneNameSubmitBtn');
    const name = inp.value.trim();
    if (!name) {
      phoneDialogErrKey = 'err_phone_name_req';
      errEl.textContent = t('err_phone_name_req');
      errEl.style.display = 'block';
      inp.focus();
      return;
    }
    phoneDialogErrKey = '';
    phoneDialogBusy = true;
    const seq = ++phoneDialogSeq;
    cancelBtn.disabled = true;
    submitBtn.disabled = true;
    errEl.style.display = 'none';
    const mode = phoneDialogState.mode;
    const fp = phoneDialogState.fp;
    try {
      if (mode === 'rename') {
        const res = await api('POST', '/api/phones/rename', { fingerprint: fp, name });
        if (seq !== phoneDialogSeq) return;
        const rec = res.phone || {};
        if (activePhoneQrFp && activePhoneQrFp === fp) {
          activePhoneQrRec = Object.assign({}, activePhoneQrRec || {}, rec);
          renderPhoneQrMeta(activePhoneQrRec);
        }
        phoneDialogBusy = false;
        cancelBtn.disabled = false;
        submitBtn.disabled = false;
        closePhoneNameDialog();
        toast(t('toast_phone_renamed') + (rec.n || name), 'ok');
        await refreshPhones();
      } else {
        const res = await api('POST', '/api/phones/issue', { name });
        if (seq !== phoneDialogSeq) return;
        const rec = res.phone || {};
        activePhoneQrRec = rec;
        activePhoneQrFp = rec.fp || '';
        activePhoneQrIssuerFp = rec.ifp || '';
        $('phoneQrImg').src = res.qrPngDataUrl || '';
        renderPhoneQrMeta(activePhoneQrRec);
        $('phoneQrText').textContent = res.qrText || '';
        $('phoneQrBox').style.display = 'flex';
        phoneDialogBusy = false;
        cancelBtn.disabled = false;
        submitBtn.disabled = false;
        closePhoneNameDialog();
        toast(t('toast_phone_auth') + (rec.n || rec.ip || ''), 'ok');
        await refreshPhones();
      }
    } catch (err) {
      if (seq !== phoneDialogSeq) return;
      phoneDialogErrKey = '';
      errEl.textContent = err.message;
      errEl.style.display = 'block';
      inp.focus();
    } finally {
      if (seq === phoneDialogSeq) {
        phoneDialogBusy = false;
        cancelBtn.disabled = false;
        submitBtn.disabled = false;
      }
    }
  };

  $('hidePhoneQrBtn').onclick = clearPhoneQr;
  $('enlargePhoneQrBtn').onclick = openPhoneQrZoomDialog;
  $('phoneQrImg').onclick = openPhoneQrZoomDialog;
  $('phoneQrImg').onkeydown = e => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      openPhoneQrZoomDialog();
    }
  };
  $('phoneQrZoomCloseBtn').onclick = closePhoneQrZoomDialog;
  $('phoneQrZoomDialog').addEventListener('click', e => {
    if (e.target === $('phoneQrZoomDialog')) closePhoneQrZoomDialog();
  });

  async function copyTextToClipboard(txt, okMsg) {
    if (!txt) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(txt);
      } else {
        const ta = document.createElement('textarea');
        ta.value = txt;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      toast(okMsg, 'ok');
    } catch (e) {
      toast(t('toast_copy_err') + e.message, 'err');
    }
  }

  $('copyPhoneQrBtn').onclick = () => copyTextToClipboard($('phoneQrText').textContent, t('toast_payload_copied'));

  $('copyPhoneLinkBtn').onclick = () => {
    const qrText = $('phoneQrText').textContent.trim();
    if (!qrText) return;
    copyTextToClipboard('dabula://import?p=' + encodeURIComponent(qrText), t('toast_link_copied'));
  };

  let inspectedDesktopPayload = '';

  function renderDesktopImportSummary(res) {
    const lhs = (res.lighthouses || []).map(l => (l.vpn_ip || '') + ((l.endpoints && l.endpoints.length) ? ' [' + l.endpoints.join(', ') + ']' : '')).join('; ') || t('sum_none');
    const exits = (res.exits || []).map(x => (x.name ? x.name + ' (' + x.vpn_ip + ')' : x.vpn_ip)).join(', ') || t('sum_none');
    const relays = (res.relays || []).join(', ') || t('sum_none');
    $('desktopImportSummary').textContent =
      t('sum_name') + (res.name || '') +
      '\n' + t('sum_vpn_ip') + (res.cidr || res.vpn_ip || '') +
      '\n' + t('sum_cert_exp') + (res.cert_not_after || '') +
      '\n' + t('sum_lhs') + lhs +
      '\n' + t('sum_exits') + exits +
      '\n' + t('sum_relays') + relays;
  }

  function renderDesktopImportSaved(res) {
    const savedEl = $('desktopImportSaved');
    savedEl.textContent = t('sum_saved') + (res.saved_path || '') + '\n' + t('sum_launch') + (res.launch_command || '');
  }

  $('desktopImportInput').oninput = () => {
    inspectedDesktopPayload = '';
    lastDesktopInspectRes = null;
    lastDesktopSaveRes = null;
    desktopImportErrKey = '';
    $('desktopImportPreview').style.display = 'none';
    $('desktopImportSaved').style.display = 'none';
    $('desktopImportErr').style.display = 'none';
  };

  $('desktopImportInspectBtn').onclick = async () => {
    const raw = $('desktopImportInput').value.trim();
    const errEl = $('desktopImportErr');
    errEl.style.display = 'none';
    desktopImportErrKey = '';
    lastDesktopSaveRes = null;
    $('desktopImportSaved').style.display = 'none';
    if (!raw) {
      desktopImportErrKey = 'err_paste_first';
      errEl.textContent = t('err_paste_first');
      errEl.style.display = 'block';
      return;
    }
    const btn = $('desktopImportInspectBtn');
    btn.disabled = true;
    try {
      const res = await api('POST', '/api/desktop/import/inspect', { payload: raw });
      inspectedDesktopPayload = raw;
      lastDesktopInspectRes = res;
      renderDesktopImportSummary(res);
      $('desktopImportYaml').textContent = res.config_yaml || '';
      if (!$('desktopImportName').value.trim() && res.name) {
        $('desktopImportName').value = res.name;
      }
      $('desktopImportPreview').style.display = 'flex';
      toast(t('toast_inspected'), 'ok');
    } catch (e) {
      inspectedDesktopPayload = '';
      lastDesktopInspectRes = null;
      $('desktopImportPreview').style.display = 'none';
      errEl.textContent = e.message;
      errEl.style.display = 'block';
    } finally {
      btn.disabled = false;
    }
  };

  $('desktopImportConfirmBtn').onclick = async () => {
    const raw = inspectedDesktopPayload || $('desktopImportInput').value.trim();
    const errEl = $('desktopImportErr');
    errEl.style.display = 'none';
    desktopImportErrKey = '';
    if (!raw) return;
    const btn = $('desktopImportConfirmBtn');
    btn.disabled = true;
    try {
      const res = await api('POST', '/api/desktop/import/save', {
        payload: raw,
        name: $('desktopImportName').value.trim(),
        confirm: true,
      });
      lastDesktopSaveRes = res;
      renderDesktopImportSaved(res);
      $('desktopImportSaved').style.display = 'block';
      toast(t('toast_desktop_saved') + (res.name || ''), 'ok');
    } catch (e) {
      errEl.textContent = e.message;
      errEl.style.display = 'block';
    } finally {
      btn.disabled = false;
    }
  };

  $('phonesBody').onclick = async e => {
    const reissueBtn = e.target.closest('button[data-reissue-phone]');
    if (reissueBtn) {
      const fp = reissueBtn.getAttribute('data-reissue-phone') || '';
      const label = reissueBtn.getAttribute('data-phone-label') || fp;
      if (!fp || reissueBtn.disabled || !window.confirm(t('confirm_reissue', { label }))) return;
      reissueBtn.disabled = true;
      try {
        const res = await api('POST', '/api/phones/reissue', { fingerprint: fp });
        const rec = res.phone || {};
        activePhoneQrRec = rec;
        activePhoneQrFp = rec.fp || '';
        activePhoneQrIssuerFp = rec.ifp || '';
        $('phoneQrImg').src = res.qrPngDataUrl || '';
        renderPhoneQrMeta(activePhoneQrRec);
        $('phoneQrText').textContent = res.qrText || '';
        $('phoneQrBox').style.display = 'flex';
        toast(t('toast_new_qr') + (rec.n || rec.ip || label), 'ok');
        await refreshPhones();
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        reissueBtn.disabled = false;
      }
      return;
    }
    const renameBtn = e.target.closest('button[data-rename-phone]');
    if (renameBtn) {
      const fp = renameBtn.getAttribute('data-rename-phone') || '';
      const curName = renameBtn.getAttribute('data-phone-name') || '';
      if (fp) openPhoneNameDialog('rename', fp, curName);
      return;
    }
    const btn = e.target.closest('button[data-kill-phone]');
    if (!btn) return;
    const fp = btn.getAttribute('data-kill-phone');
    const label = btn.getAttribute('data-phone-label') || fp;
    if (!fp || !window.confirm(t('confirm_kill_phone', { label }))) return;
    btn.disabled = true;
    try {
      await api('POST', '/api/phones/revoke', { scope: 'phone', target: fp });
      if (activePhoneQrFp && activePhoneQrFp === fp) {
        clearPhoneQr();
      }
      toast(t('toast_phone_revoked') + label, 'ok');
      await refreshPhones();
    } catch (err) {
      btn.disabled = false;
      toast(err.message, 'err');
    }
  };

  $('phoneIssuersBar').onclick = async e => {
    const btn = e.target.closest('button[data-kill-issuer]');
    if (!btn) return;
    const fp = btn.getAttribute('data-kill-issuer');
    const label = btn.getAttribute('data-issuer-label') || fp;
    if (!fp || !window.confirm(t('confirm_kill_issuer', { label }))) return;
    btn.disabled = true;
    try {
      await api('POST', '/api/phones/revoke', { scope: 'issuer', target: fp });
      if (activePhoneQrIssuerFp && activePhoneQrIssuerFp === fp) {
        clearPhoneQr();
      }
      toast(t('toast_issuer_revoked') + label, 'warn');
      await refreshPhones();
    } catch (err) {
      btn.disabled = false;
      toast(err.message, 'err');
    }
  };

  $('killAllPhonesBtn').onclick = async () => {
    if (!window.confirm(t('confirm_kill_all'))) return;
    const btn = $('killAllPhonesBtn');
    btn.disabled = true;
    try {
      await api('POST', '/api/phones/revoke', { scope: 'all' });
      clearPhoneQr();
      toast(t('toast_all_revoked'), 'warn');
      await refreshPhones();
    } catch (e) {
      toast(e.message, 'err');
    } finally {
      btn.disabled = false;
    }
  };

  function setLang(lang, persist) {
    currentLang = (lang === 'ru') ? 'ru' : 'en';
    if (persist) {
      try { localStorage.setItem(LANG_KEY, currentLang); } catch (_) {}
    }
    applyStaticTranslations();
    renderExtIp();
    renderStamp();
    if (state) {
      renderState(state);
      if (state.phoneVpn && state.phoneVpn.enabled && !lastPhonesData) {
        const pv = state.phoneVpn;
        const badge = $('phonesBadge');
        badge.textContent = fmtPhonesBadge(pv.activeCount || 0, pv.totalCount || 0);
        badge.className = 'pill ' + (pv.activeCount ? 'ok' : '');
        const poolEl = $('phonesPoolBadge');
        if (pv.poolCidr) {
          poolEl.textContent = t('pool_prefix') + pv.poolCidr;
          poolEl.style.display = '';
        }
      }
    }
    if (lastPhonesData) renderPhonesData(lastPhonesData);
    if (activePhoneQrRec) {
      renderPhoneQrMeta(activePhoneQrRec);
      if ($('phoneQrZoomDialog').open) {
        $('phoneQrZoomMeta').textContent = $('phoneQrMeta').textContent || '';
      }
    }
    if (phoneDialogState) {
      updatePhoneDialogCopy(phoneDialogState.mode);
      if (phoneDialogErrKey && $('phoneNameDialogErr').style.display === 'block') {
        $('phoneNameDialogErr').textContent = t(phoneDialogErrKey);
      }
    }
    if (lastDesktopInspectRes) renderDesktopImportSummary(lastDesktopInspectRes);
    if (lastDesktopSaveRes) renderDesktopImportSaved(lastDesktopSaveRes);
    if (desktopImportErrKey && $('desktopImportErr').style.display === 'block') {
      $('desktopImportErr').textContent = t(desktopImportErrKey);
    }
  }

  $('langSwitch').onclick = e => {
    const btn = e.target.closest('button[data-lang]');
    if (!btn) return;
    const lang = btn.getAttribute('data-lang');
    if (lang === 'en' || lang === 'ru') setLang(lang, true);
  };

  setLang(currentLang, false);
  refresh();
  setInterval(refresh, 3000);
  setInterval(() => { if (phonesEnabled) refreshPhones(); }, 5000);
})();
</script>
</body>
</html>
`
