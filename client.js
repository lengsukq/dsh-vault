/* dsh-vault browser half: Settings → 备份与恢复
 * Zero external UI primitive imports; uses only DSH `--dsw-alias-*` theme tokens.
 */
window.__ModuleLoader__.load({
  id: 'dsh-vault',
  factory: (require) => {
    const React = require('react');
    const h = React.createElement;
    const { useState, useEffect, useCallback } = React;
    const module = { exports: {} };
    const exports = module.exports;

    const inject = ['slots'];
    const CSRF = { 'x-vault-request': '1' };

    function ensureStyles() {
      if (typeof document === 'undefined') return () => {};
      const id = 'dsh-vault-styles';
      if (document.getElementById(id)) return () => {};
      const style = document.createElement('style');
      style.id = id;
      style.textContent = `
        .dsh-vault { display: flex; flex-direction: column; gap: 16px; color: var(--dsw-alias-label-primary); font-size: 13px; line-height: 1.5; max-width: 780px; }
        .dsh-vault-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
        .dsh-vault-title { font-size: 18px; font-weight: 600; margin: 0; color: var(--dsw-alias-label-primary); }
        .dsh-vault-sub { font-size: 12px; color: var(--dsw-alias-label-secondary); margin: 4px 0 0; }
        .dsh-vault { width:100%; min-width:0; overflow-wrap:anywhere; container-type:inline-size; }
        .dsh-vault * { box-sizing:border-box; min-width:0; font-family:inherit; }
        .dsh-vault button:focus-visible { outline:2px solid var(--dsw-alias-brand-primary); outline-offset:2px; }
        .dsh-vault-tabs { display:grid; grid-template-columns:repeat(4,1fr); background:var(--dsw-alias-bg-layer-2); border-radius:12px; padding:4px; gap:4px; }
        .dsh-vault-tab { font-size:13px; border:0; border-radius:9px; padding:8px 4px; background:transparent; color:var(--dsw-alias-label-secondary); cursor:pointer; }
        .dsh-vault-tab:hover { color:var(--dsw-alias-label-primary); }
        .dsh-vault-tab.active { color:var(--dsw-alias-label-primary); font-weight:600; background:var(--dsw-alias-bg-base); box-shadow:0 1px 4px var(--dsw-alias-border-l1); }
        .dsh-vault-options { display:grid; grid-template-columns:1fr 1fr; gap:10px; }
        .dsh-vault-option { display:flex; align-items:center; text-align:left; gap:10px; padding:14px; border:1px solid var(--dsw-alias-border-l2); border-radius:12px; cursor:pointer; }
        .dsh-vault-option input { accent-color:var(--dsw-alias-brand-primary); margin:0; flex:none; width:16px; height:16px; }
        .dsh-vault-option:has(:checked) { border-color:var(--dsw-alias-brand-primary); background:color-mix(in srgb,var(--dsw-alias-brand-primary) 6%,transparent); }
        .dsh-vault-option small { display:block; font-size:12px; color:var(--dsw-alias-label-secondary); margin-top:3px; }
        .dsh-vault-file { width:100%; border:1px dashed var(--dsw-alias-border-l2); padding:16px; border-radius:10px; font-size:13px; }
        .dsh-vault-file::file-selector-button { border:0; border-radius:7px; background:var(--dsw-alias-bg-layer-2); color:inherit; padding:8px 12px; margin-right:10px; cursor:pointer; }
        @container (max-width:440px) { .dsh-vault-tabs {grid-template-columns:1fr 1fr} .dsh-vault-tab {min-height:40px} .dsh-vault-options {grid-template-columns:1fr} .dsh-vault .dsh-vault-btn {width:100%;justify-content:center} }
        @media (prefers-reduced-motion:reduce) { .dsh-vault .dsh-vault-progress-bar {animation:none;width:100%} }
        .dsh-vault-card { background: var(--dsw-alias-bg-layer-1); border: 1px solid var(--dsw-alias-border-l2); border-radius: 14px; padding: 18px; display: flex; flex-direction: column; gap: 12px; }
        .dsh-vault-card-title { font-size: 14px; font-weight: 600; margin: 0; }
        .dsh-vault-row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
        .dsh-vault-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(140px,100%), 1fr)); gap: 10px; align-items: end; }
        @container (max-width:440px) { .dsh-vault-grid:has(.dsh-vault-field) { grid-template-columns: 1fr; } }
        .dsh-vault { --line:var(--dsw-alias-border-l2); --muted:var(--dsw-alias-label-secondary); --blue:var(--ink); --soft:var(--dsw-alias-border-l1); font-variant-numeric:tabular-nums; }
        .dsh-vault :is(input,select,summary,button):focus-visible {outline:2px solid var(--blue);outline-offset:2px}
        .dsh-vault .dsh-vault-tabs {background:var(--soft)}
        .dsh-vault-nav {display:flex;gap:clamp(8px,4cqw,28px);border-bottom:1px solid var(--line)}
        .dsh-vault-nav button {background:none;color:var(--muted);border:0;border-bottom:2px solid transparent;padding:8px 2px;font-size:14px;cursor:pointer}
        .dsh-vault-nav button:last-child {margin-left:auto}
        .dsh-vault-nav button:hover,.dsh-vault-nav button[aria-pressed=true] {color:inherit}
        .dsh-vault-nav button[aria-pressed=true] {border-color:var(--blue);font-weight:600}
        .dsh-vault-stat {background:var(--soft);border-radius:10px;padding:12px}
        .dsh-vault-stat-val {font-size:20px;font-weight:600}
        .dsh-vault-stat-lbl {color:var(--muted);font-size:12px}
        .dv-filters {display:flex;gap:8px;align-items:center;flex-wrap:wrap}
        .dv-filters :is(select,button) {min-height:34px;font-size:13px}
        .dv-filters button {margin-left:auto}
        .dv-panel {border:1px solid var(--line);border-radius:16px;background:var(--dsw-alias-bg-layer-1);padding:clamp(14px,3cqw,24px)}
        .dv-totals {display:grid;grid-template-columns:1fr 1fr 1.2fr;padding-bottom:20px;margin-bottom:18px;border-bottom:1px solid var(--line)}
        .dv-total:not(:last-child) {padding-right:3cqw}
        .dv-total + .dv-total {border-left:1px solid var(--line);padding-left:3cqw}
        .dv-total strong {display:block;font-weight:600;font-size:clamp(18px,3.6cqw,27px);letter-spacing:-.025em;margin:3px 0;line-height:1.35}
        .dv-total small,.dv-note {font-size:12px;color:var(--muted);font-weight:400;letter-spacing:normal}
        .dv-between {display:flex;align-items:center;justify-content:space-between;gap:6px 12px;flex-wrap:wrap}
        .dv-toggle {display:flex;gap:2px;background:var(--soft);padding:3px;border-radius:10px;flex-wrap:wrap}
        .dv-toggle button {background:none;border:0;border-radius:7px;padding:5px 10px;min-height:30px;color:var(--muted);cursor:pointer;font-size:13px}
        .dv-toggle button:hover {color:inherit}
        .dv-toggle button[aria-pressed=true] {background:var(--dsw-alias-bg-layer-1);color:inherit;box-shadow:0 1px 4px var(--line);font-weight:600}
        .dv-plot {position:relative;height:142px;align-items:stretch;background:repeating-linear-gradient(to top,var(--line) 0 1px,transparent 1px 25%);margin:12px 0 6px}
        .dv-slot {position:absolute;top:0;bottom:0;display:flex;align-items:end;justify-content:center}
        .dv-single {display:grid;gap:9px;margin-top:14px;padding:14px;background:var(--soft);border-radius:10px}
        .dv-slot:hover {background:var(--soft)}
        .dv-column {display:flex;flex-direction:column-reverse;width:80%;max-width:36px;border-radius:4px 4px 0 0;overflow:hidden}
        .dv-key {display:inline-block;width:9px;height:9px;border-radius:3px;margin-right:5px}
        .dv-breakdown {border:1px solid var(--line);border-radius:14px;background:var(--dsw-alias-bg-layer-1)}
        .dv-breakdown details + details {border-top:1px solid var(--line)}
        .dv-breakdown summary {cursor:pointer;padding:16px 18px;font-weight:550;font-size:14px;list-style:none;display:flex;gap:10px;align-items:center}
        .dv-breakdown summary::-webkit-details-marker {display:none}
        .dv-breakdown summary:hover {background:var(--soft)}
        .dv-breakdown summary::after {content:'';width:6px;height:6px;border:solid var(--muted);border-width:0 1.5px 1.5px 0;transform:rotate(45deg);flex:none}
        .dv-breakdown details[open] summary::after {transform:rotate(225deg)}
        .dv-breakdown summary .dv-summary-title {flex:none;white-space:nowrap}
        .dv-breakdown summary .dv-note {margin-left:auto;text-align:right;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
        .dv-body {display:grid;gap:12px;padding:0 18px 18px}
        .dv-track {height:5px;background:var(--soft);border-radius:6px;margin-top:6px;overflow:hidden}
        .dv-track div {height:100%;background:var(--blue);border-radius:inherit}
        .dv-heat {display:grid;grid-template-columns:20px repeat(24,1fr);gap:2px;align-items:center;font-size:11px;color:var(--muted)}
        .dv-heat-hour {grid-column:span 4;white-space:nowrap}
        .dv-empty {padding:36px 12px;text-align:center;color:var(--muted)}
        @container (max-width:540px) {
          .dv-totals {grid-template-columns:1fr 1fr;gap:14px 0;padding-bottom:14px;margin-bottom:14px}
          .dv-total:nth-child(2) {padding-right:0}
          .dv-total:last-child {grid-column:1/-1;padding:12px 0 0;border:0;border-top:1px solid var(--line);display:flex;align-items:center;gap:6px 12px;flex-wrap:wrap}
          .dv-total:last-child strong {margin:0}
          .dv-filters .dsh-vault-btn {width:auto;padding:0 10px;margin-left:0}
          .dv-toggle button {padding:4px 8px}
          .dv-breakdown summary {padding:14px;font-size:13px}
          .dv-body {padding:0 14px 14px}
          .dv-heat {gap:1px;font-size:10px}
        }
        .dsh-vault-field { display: flex; flex-direction: column; justify-content: flex-end; gap: 4px; flex: 1 1 210px; min-width: 0; }
        .dsh-vault-label { font-size: 12px; color: var(--dsw-alias-label-secondary); }
        .dsh-vault-input { min-height: 38px; padding: 0 10px; border-radius: 9px; border: 1px solid var(--dsw-alias-border-l2); background: var(--dsw-alias-bg-base); color: var(--dsw-alias-label-primary); font-size: 13px; box-sizing: border-box; }
        .dsh-vault-input:focus { outline: none; border-color: var(--dsw-alias-brand-primary); }
        .dsh-vault-btn { min-height: 38px; padding: 0 14px; border-radius: 9px; border: 1px solid var(--dsw-alias-border-l2); background: var(--dsw-alias-bg-layer-2); color: var(--dsw-alias-label-primary); font-size: 13px; cursor: pointer; display: inline-flex; align-items: center; gap: 6px; }
        .dsh-vault-btn:hover:not(:disabled) { border-color: var(--dsw-alias-brand-primary); }
        .dsh-vault-btn:disabled { opacity: 0.5; cursor: not-allowed; }
        .dsh-vault-btn-primary { background: var(--dsw-alias-label-primary); border-color: var(--dsw-alias-label-primary); color: var(--dsw-alias-bg-base); font-weight: 500; }
        .dsh-vault-btn-danger { color: var(--dsw-alias-state-error-primary); border-color: var(--dsw-alias-state-error-primary); background: transparent; }
        .dsh-vault-alert { padding: 10px 12px; border-radius: 8px; border: 1px solid var(--dsw-alias-border-l2); background: var(--dsw-alias-bg-layer-2); font-size: 12px; white-space: pre-wrap; }
        .dsh-vault-alert-ok { border-color: var(--dsw-alias-state-success-primary); color: var(--dsw-alias-state-success-primary); }
        .dsh-vault-alert-warn { border-color: var(--dsw-alias-state-warn-primary); color: var(--dsw-alias-state-warn-primary); }
        .dsh-vault-alert-err { border-color: var(--dsw-alias-state-error-primary); color: var(--dsw-alias-state-error-primary); }
        .dsh-vault-list { display: flex; flex-direction: column; border: 1px solid var(--dsw-alias-border-l1); border-radius: 8px; overflow: hidden; }
        .dsh-vault-item { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 10px 12px; border-bottom: 1px solid var(--dsw-alias-border-l1); flex-wrap: wrap; }
        .dsh-vault-item:last-child { border-bottom: none; }
        .dsh-vault-mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
        .dsh-vault-badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; background: var(--dsw-alias-bg-layer-2); border: 1px solid var(--dsw-alias-border-l1); color: var(--dsw-alias-label-secondary); }
        .dsh-vault-badge-ok { color: var(--dsw-alias-state-success-primary); border-color: var(--dsw-alias-state-success-primary); }
        .dsh-vault-badge-warn { color: var(--dsw-alias-state-warn-primary); border-color: var(--dsw-alias-state-warn-primary); }
        .dsh-vault-progress { height: 4px; width: 100%; border-radius: 2px; background: var(--dsw-alias-bg-layer-2); overflow: hidden; }
        .dsh-vault-progress-bar { height: 100%; width: 45%; background: var(--dsw-alias-brand-primary); animation: dshVaultBar 1.2s ease-in-out infinite; }
        @keyframes dshVaultBar { 0% { transform: translateX(-100%); } 100% { transform: translateX(260%); } }
        .dsh-vault-ul { margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 4px; font-size: 12px; }
        .dsh-vault-check { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; cursor: pointer; }
        .dsh-vault-actions {display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:flex-end;border-top:1px solid var(--line);padding-top:12px}
        .dsh-vault-hint {border-radius:10px;background:var(--soft);padding:10px 12px;font-size:12px}
        .dsh-vault-hint strong {display:block;margin-bottom:3px;font-size:13px}
        .dsh-vault-hint[data-invalid=true] {border-inline-start:3px solid var(--dsw-alias-state-error-primary)}
        .dsh-vault-check input {flex:none;accent-color:var(--blue);width:16px;height:16px}
        .dsh-vault-editor {border:0;margin:0;min-inline-size:0}
        .dsh-vault-editor:disabled {opacity:.7}
        .dsh-vault .dsh-vault-btn {max-width:100%;white-space:normal}
        .dsh-vault :disabled {cursor:not-allowed}
        @container (max-width:480px) {
          .dsh-vault .dsh-vault-actions {display:grid;grid-template-columns:minmax(0,1fr)}
          .dsh-vault-actions .dsh-vault-btn {justify-content:center}
          .dsh-vault .dsh-vault-row > .dsh-vault-field {flex-basis:100%}
          .dsh-vault-card :is(.dsh-vault-input,.dsh-vault-btn,.dsh-vault-check) {min-height:44px}
          .dsh-vault-card .dsh-vault-grid:has(.dsh-vault-stat) {grid-template-columns:repeat(2,minmax(0,1fr))}
          .dsh-vault-option {padding:11px}
        }
        .dv-logs {display:grid;grid-template-columns:minmax(0,1fr);gap:10px}
        .dv-search {display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px}
        .dv-search input {width:100%}
        .dv-pages {display:grid;grid-template-columns:auto 1fr auto;align-items:center;text-align:center;gap:8px}
        .dv-requests {border-bottom:1px solid var(--line)}
        .dv-request {border-top:1px solid var(--line)}
        .dv-request summary {display:grid;grid-template-columns:minmax(0,1fr) auto 12px;
          grid-template-areas:'head nums arrow' 'meta meta arrow';
          cursor:pointer;list-style:none;align-items:center;gap:5px 14px;padding:15px 4px;font-size:13px}
        .dv-request summary::-webkit-details-marker {display:none}
        .dv-request summary::after {content:'';grid-area:arrow;justify-self:end;width:6px;height:6px;transform:rotate(45deg);border:solid var(--muted);border-width:0 1.5px 1.5px 0}
        .dv-request[open] summary::after {transform:rotate(225deg)}
        @media (hover:hover) {.dv-request summary:hover {background:var(--soft)}}
        .dv-req-row {display:flex;align-items:center;gap:10px;min-width:0}
        .dv-req-head {grid-area:head;justify-content:space-between}
        .dv-req-meta {grid-area:meta;justify-content:space-between;color:var(--muted);font-size:12px}
        .dv-req-nums {grid-area:nums;gap:12px;font-size:12px}
        .dv-model,.dv-source {overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
        .dv-model {flex:1 1 auto;font-size:14px;font-weight:600}
        .dv-source {flex:1 1 auto}
        .dv-request time {flex:none;text-align:right;white-space:nowrap}
        .dv-usage {flex:none;min-width:78px;text-align:right;white-space:nowrap}
        .dv-duration {flex:none;min-width:54px;text-align:right;white-space:nowrap}
        .dv-cost {flex:none;min-width:86px;text-align:right;white-space:nowrap}
        .dv-status {flex:none;font-size:12px;display:flex;align-items:center;gap:5px;white-space:nowrap}
        .dv-status::before {content:'';width:6px;height:6px;border-radius:50%;background:var(--muted);flex:none}
        .dv-status[data-state=success]::before {background:var(--dsw-alias-state-success-primary)}
        .dv-status[data-state=failed]::before {background:var(--dsw-alias-state-error-primary)}
        .dv-request-info {background:var(--soft);padding:14px;border-radius:12px;margin:0 0 14px;display:grid;gap:9px;font-size:12px}
        .dv-request-info div {display:grid;grid-template-columns:7em minmax(0,1fr);gap:8px}
        .dv-request-info dt {color:var(--muted)}
        .dv-request-info dd {margin:0;overflow-wrap:anywhere;user-select:text}
        .dv-plot-details summary {cursor:pointer;padding:5px 0;min-height:36px;display:flex;align-items:center}
        .dv-export {min-height:34px;flex:none}
        @container (max-width:660px) {
          .dv-request summary {grid-template-columns:minmax(0,1fr) 12px;grid-template-areas:'head arrow' 'meta meta' 'nums nums';gap:6px 8px;padding:15px 2px}
          .dv-req-nums {margin-top:2px;gap:4px 12px;flex-wrap:wrap}
          .dv-usage,.dv-duration {min-width:0;text-align:left}
          .dv-cost {min-width:0;margin-left:auto;text-align:right}
          .dsh-vault-nav {justify-content:space-between;gap:4px}
          .dsh-vault-nav button:last-child {margin:0}
          .dsh-vault-nav button {min-height:44px;padding:8px 5px}
          .dv-filters {display:grid;grid-template-columns:1fr 1fr auto}
          .dv-filters :is(button,select),.dv-logs :is(button,select,input) {min-height:42px}
          .dv-filters .dsh-vault-btn {min-width:66px;justify-content:center;margin-left:0}
          .dsh-vault .dsh-vault-card {padding:14px}
          .dsh-vault-grid .dsh-vault-field {max-width:100%}
        }
        @container (max-width:340px) {
          .dv-req-meta {flex-wrap:wrap;gap:3px 10px}
          .dv-source,.dv-request time {flex:1 1 100%;text-align:left}
          .dv-filters {grid-template-columns:1fr 1fr}
          .dv-filters .dsh-vault-btn {grid-column:1/-1;width:100%}
          .dv-search {grid-template-columns:1fr}
          .dv-request-info div {grid-template-columns:1fr;gap:2px}
        }
.dsh-vault { --ink:#3256bc; --paper:var(--dsw-alias-bg-layer-1); --line:var(--dsw-alias-border-l2); --dim:var(--dsw-alias-label-secondary); --wash:color-mix(in srgb,var(--ink) 8%,var(--paper)); --edge:color-mix(in srgb,var(--ink) 30%,var(--line)); }
body[data-ds-dark-theme] .dsh-vault { --ink:#a4bdff }

.dsh-vault {--blue:var(--ink);--soft:color-mix(in srgb,var(--ink) 6%,var(--paper));--mint:#007463;--purple:#7544b5;--dsw-alias-brand-primary:var(--ink);--dsw-alias-chart-tools:#9357dc;--dsw-alias-chart-system:#43bfad}
body[data-ds-dark-theme] .dsh-vault {--mint:#63ddc4;--purple:#cda6ff;--dsw-alias-chart-tools:#c289ff;--dsw-alias-chart-system:#38b399}
.dsh-vault-title {display:flex;align-items:center;gap:11px;font-size:20px;letter-spacing:-.025em}
.dv-logo {width:38px;height:38px;padding:8px;color:white;border-radius:12px;background:linear-gradient(135deg,#245ed4,#7751cf)}
.dsh-vault-nav {display:grid;grid-template-columns:repeat(5,minmax(0,1fr));background:var(--soft);border:0;gap:4px;padding:4px;border-radius:14px}
.dsh-vault-nav button {display:flex;gap:7px;align-items:center;justify-content:center;font-weight:500;min-height:40px;padding:6px 2px;border:0;border-radius:10px}
.dsh-vault-nav button:last-child {margin:0}
.dsh-vault-nav button[aria-pressed=true],.dv-toggle button[aria-pressed=true],.dsh-vault-tab.active {background:var(--paper);color:var(--ink);box-shadow:0 1px 6px #20376518}
.dsh-vault-nav button:hover,.dv-breakdown details[open]>summary {color:var(--ink)}
.dsh-vault .dsh-vault-btn:not(.dsh-vault-btn-danger):not(.dsh-vault-btn-primary) {background:var(--paper);border-color:var(--line);font-weight:500}
.dsh-vault .dsh-vault-btn:not(.dsh-vault-btn-danger):not(.dsh-vault-btn-primary):enabled:hover {color:var(--ink);background:var(--wash);border-color:var(--edge)}
.dsh-vault .dsh-vault-btn-primary {background:#355cca;border-color:transparent;color:white;font-weight:600}
.dsh-vault :is(.dsh-vault-btn,.dsh-vault-input){border-radius:10px}
.dv-filters .dsh-vault-btn {color:var(--ink)}
.dv-panel,.dsh-vault-card,.dv-breakdown {border-radius:17px;box-shadow:0 3px 12px #132b5207}
.dv-totals {gap:10px;border:0;padding:0;margin-bottom:24px}
.dv-totals .dv-total {--metric:var(--ink);background:color-mix(in srgb,var(--metric) 8%,var(--paper));border:none;border-radius:13px;padding:clamp(12px,2cqw,18px)}
.dv-total:nth-child(2){--metric:var(--mint)}
.dv-total:nth-child(3){--metric:var(--purple)}
.dv-total strong,.dv-total>.dv-note:first-child {color:var(--metric)}
.dv-total>.dv-note:first-child{font-weight:600;display:flex;gap:6px;align-items:center;font-size:13px}
.dv-metric-icon,.dv-nav-icon{width:17px;height:17px;flex:none}
.dv-total strong {font-size:clamp(19px,3.5cqw,26px);margin:6px 0;font-weight:650;letter-spacing:-.035em}
.dv-total small{color:inherit}
.dv-plot {height:155px;background:repeating-linear-gradient(to top,var(--line) 0 1px,transparent 1px 25%);margin-top:16px}
.dv-column {border-radius:7px 7px 2px 2px}
.dv-breakdown details>summary:before {content:'';height:15px;width:4px;flex:none;background:var(--ink);border-radius:2px}
.dv-breakdown details:nth-child(2)>summary:before{background:var(--mint)}
.dv-breakdown details:nth-child(3)>summary:before{background:var(--purple)}
.dv-breakdown details:nth-child(4)>summary:before{background:#e88e35}
.dv-breakdown details>summary{padding:16px;gap:9px}
.dv-request[open] summary {color:var(--ink)}
.dv-empty {padding:28px 16px;background:var(--soft);border-radius:14px;text-align:center;color:var(--muted)}
.dsh-vault-option:has(:checked){background:var(--wash);border-color:var(--edge)}
.dsh-vault-option:hover {border-color:var(--ink)}
.dsh-vault-card-title {font-size:15px}
@container(max-width:505px){
 .dsh-vault-nav button{flex-direction:column;gap:4px;font-size:12px;min-height:52px}
 .dv-totals {grid-template-columns:1fr 1fr;gap:8px;margin-bottom:16px}
 .dv-totals .dv-total:last-child{grid-column:1/-1;display:flex;flex-wrap:wrap;align-items:center;gap:4px 12px;padding:12px}
 .dv-total:last-child strong{margin:0}
 .dv-total .dv-note{line-height:1.5}
 .dv-breakdown details>summary{padding:13px 10px}
}
@media(pointer:coarse){.dsh-vault :is(.dv-toggle button,.dsh-vault-btn,.dsh-vault-input,.dsh-vault-tab){min-height:44px}}
      `;
      document.head.appendChild(style);
      return () => {
        try { style.remove(); } catch {}
      };
    }

    async function apiJson(path, body) {
      const res = await fetch(path, body === undefined ? { cache: 'no-store' } : {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...CSRF },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
      if (!res.ok && data.ok !== false) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      return data;
    }

    function formatBytes(n) {
      const num = Number(n) || 0;
      if (num < 1024) return `${num} B`;
      if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
      return `${(num / (1024 * 1024)).toFixed(2)} MB`;
    }

    function VaultSection({ text, loading, setLoading, onDirtyChange }) {
      const [local, setLocal] = useState(true);
      const [tab, setTab] = useState('backup');
      const [status, setStatus] = useState(null);
      const [initializing, setInitializing] = useState(true);
      const [versionsLoaded, setVersionsLoaded] = useState(false);
      const [message, setMessage] = useState(null); // { kind: 'ok'|'warn'|'err', text }

      // Backup tab state
      const [preview, setPreview] = useState(null);
      const [backupPw, setBackupPw] = useState('');
      const [backupPw2, setBackupPw2] = useState('');
      const [deviceLabel, setDeviceLabel] = useState('');

      // Restore tab state
      const [versions, setVersions] = useState([]);
      const [restorePw, setRestorePw] = useState('');
      const [selectedVersion, setSelectedVersion] = useState(null);
      const [localFile, setLocalFile] = useState(null);
      const [inspection, setInspection] = useState(null);
      const [allowEndpoint, setAllowEndpoint] = useState(false);
      const [restoreResult, setRestoreResult] = useState(null);

      // WebDAV tab state
      const [davUrl, setDavUrl] = useState('');
      const [davDir, setDavDir] = useState('/dsh-vault');
      const [davUser, setDavUser] = useState('');
      const [davPw, setDavPw] = useState('');
      const [davAllowHttp, setDavAllowHttp] = useState(false);

      const saved = status?.webdav;
      const dirty = status && (davUrl !== (saved?.url || saved?.defaultUrl || '') || davDir !== (saved?.remoteDir || '/dsh-vault') ||
        davUser !== (saved?.username || '') || davPw !== '' || davAllowHttp !== Boolean(saved?.allowInsecureHttp) || deviceLabel !== (status.deviceLabel || ''));
      useEffect(() => {
        onDirtyChange(Boolean(dirty));
        return () => onDirtyChange(false);
      }, [dirty, onDirtyChange]);
      const shortPassword = backupPw.length > 0 && backupPw.length < 8;
      const mismatch = backupPw !== backupPw2;
      const invalidPassword = shortPassword || mismatch;
      const needsEndpointApproval = Boolean(inspection?.endpointChanges?.length && !allowEndpoint);

      function applyStatus(data) {
        setStatus(data);
        setDeviceLabel(data.deviceLabel || '');
        setDavUrl(data.webdav?.url || data.webdav?.defaultUrl || '');
        setDavDir(data.webdav?.remoteDir || '/dsh-vault');
        setDavUser(data.webdav?.username || '');
        setDavAllowHttp(Boolean(data.webdav?.allowInsecureHttp));
      }

      const loadStatus = useCallback(async () => {
        try {
          const data = await apiJson('/api/vault/status');
          if (!data.ok) throw new Error(data.error || '状态不可用');
          applyStatus(data);
        } catch (err) {
          setMessage({ kind: 'err', text: `读取状态失败: ${err.message}` });
        }
      }, []);

      const runInspectBackup = useCallback(async () => {
        setLoading(true);
        setMessage(null);
        try {
          const data = await apiJson('/api/vault/backup/inspect', {});
          if (!data.ok) throw new Error(data.error || '预检失败');
          setPreview(data);
        } catch (err) {
          setMessage({ kind: 'err', text: err.message });
        } finally {
          setLoading(false);
        }
      }, []);

      const loadVersions = useCallback(async () => {
        setLoading(true);
        setMessage(null);
        try {
          const data = await apiJson('/api/vault/versions/list', {});
          if (!data.ok) throw new Error(data.error || '加载版本失败');
          setVersions(data.versions || []);
          setVersionsLoaded(true);
        } catch (err) {
          setMessage({ kind: 'err', text: err.message });
        } finally {
          setLoading(false);
        }
      }, []);

      useEffect(() => {
        loadStatus().finally(() => setInitializing(false));
      }, [loadStatus]);

      const handleUpload = async () => {
        if (backupPw.length > 0 && backupPw.length < 8) {
          setMessage({ kind: 'err', text: '备份密码长度至少需要 8 位字符。' });
          return;
        }
        if (backupPw !== backupPw2) {
          setMessage({ kind: 'err', text: '两次输入的备份密码不一致。' });
          return;
        }
        const encryptedWithPassword = backupPw.length > 0;
        setLoading(true);
        setMessage(null);
        try {
          const data = await apiJson('/api/vault/backup/upload', { password: backupPw, deviceLabel });
          if (!data.ok) throw new Error(data.error || '上传失败');
          setMessage({
            kind: 'ok',
            text: encryptedWithPassword
              ? `加密备份已上传并校验通过：${data.version.name}（${formatBytes(data.version.size)}）。请妥善保存备份密码，遗失无法解密。`
              : `无密码备份已上传并校验通过：${data.version.name}（${formatBytes(data.version.size)}）。使用本机密钥加密，仅当前设备可恢复。`,
          });
          setBackupPw('');
          setBackupPw2('');
          setVersions([]);
          setVersionsLoaded(false);
          await loadStatus();
        } catch (err) {
          setMessage({ kind: 'err', text: err.message });
        } finally {
          setLoading(false);
        }
      };

      const handleExport = async (directDownload = false) => {
        if ((backupPw.length > 0 && backupPw.length < 8) || backupPw !== backupPw2) {
          setMessage({
            kind: 'err',
            text: backupPw.length > 0
              ? '请先输入至少 8 位且两次一致的备份密码，或将两项都留空。'
              : '如不设密码，请将确认密码也留空。',
          });
          return;
        }
        const encryptedWithPassword = backupPw.length > 0;
        const passwordlessNote = encryptedWithPassword ? '' : ' · 未设密码，使用本机密钥（仅当前设备可恢复）';
        setLoading(true);
        setMessage(null);
        try {
          const file = !directDownload && window.showSaveFilePicker && await window.showSaveFilePicker({
            suggestedName: `dsh-vault-${new Date().toISOString().replace(/[:.]/g, '-')}.zip`,
            types: [{ description: '加密备份', accept: { 'application/zip': ['.zip'] } }],
          });
          const res = await fetch('/api/vault/backup/export', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', ...CSRF },
            body: JSON.stringify({ password: backupPw, deviceLabel }),
          });
          if (!res.ok) {
            const errData = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
            throw new Error(errData.error || '导出失败');
          }
          const blob = await res.blob();
          if (blob.type !== 'application/zip' || !blob.size) throw new Error('未收到备份文件，请刷新页面后重试。');
          if (file) {
            const output = await file.createWritable();
            await blob.stream().pipeTo(output);
            setMessage({ kind: 'ok', text: `已保存 ${file.name} · ${formatBytes(blob.size)}${passwordlessNote}` });
          } else {
            const cd = res.headers.get('content-disposition') || '';
            const match = /filename="([^"]+)"/.exec(cd);
            const filename = match ? match[1] : 'dsh-vault-backup.zip';
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = filename;
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 60000);
            setMessage({ kind: 'ok', text: `已开始下载 ${filename}，请在浏览器下载列表中确认。${passwordlessNote}` });
          }
          setBackupPw('');
          setBackupPw2('');
        } catch (err) {
          if (err.name === 'AbortError') return;
          setMessage({ kind: 'err', text: err.message });
        } finally {
          setLoading(false);
        }
      };

      const handleInspectRemote = async (versionName) => {
        setLoading(true);
        setMessage(null);
        setInspection(null);
        setRestoreResult(null);
        setAllowEndpoint(false);
        try {
          const data = await apiJson('/api/vault/versions/inspect', { versionName, password: restorePw });
          if (!data.ok) throw new Error(data.error || '解析失败');
          if (data.locked) throw new Error('该备份设置了密码，请输入备份密码后再试。');
          setSelectedVersion(versionName);
          setLocalFile(null);
          setInspection(data);
        } catch (err) {
          setMessage({ kind: 'err', text: err.message });
        } finally {
          setLoading(false);
        }
      };

      const handleInspectLocal = async (file) => {
        if (!file) return;
        setLoading(true);
        setMessage(null);
        setInspection(null);
        setRestoreResult(null);
        setAllowEndpoint(false);
        try {
          if (file.size > 128 * 1024 * 1024) throw new Error('文件超过 128 MiB，无法导入。请选择较小的备份。');
          const res = await fetch('/api/vault/local/inspect', {
            method: 'POST',
            headers: { ...CSRF, 'x-vault-password': encodeURIComponent(restorePw) },
            body: file,
          });
          const data = await res.json();
          if (!res.ok || !data.ok) throw new Error(data.error || '本地 ZIP 解析失败');
          if (data.locked) throw new Error('该备份设置了密码，请输入备份密码后再试。');
          setLocalFile(file);
          setSelectedVersion(null);
          setInspection(data);
        } catch (err) {
          setMessage({ kind: 'err', text: err.message });
        } finally {
          setLoading(false);
        }
      };

      const handleConfirmRestore = async () => {
        if (!inspection || loading) return;
        if ((inspection.endpointChanges || []).length > 0 && !allowEndpoint) {
          setMessage({ kind: 'warn', text: '存在端点地址变更，请先勾选确认。' });
          return;
        }
        const source = localFile?.name || selectedVersion;
        if (!source || !window.confirm(text('恢复将修改本机配置。确认使用以下备份？', 'Restore will change this device’s configuration. Use this backup?') + '\n' + source)) return;
        setLoading(true);
        setMessage(null);
        try {
          let data;
          if (localFile) {
            const res = await fetch('/api/vault/local/restore', {
              method: 'POST',
              headers: {
                ...CSRF,
                'x-vault-password': encodeURIComponent(restorePw),
                'x-vault-confirm': '1',
                'x-vault-allow-endpoint': allowEndpoint ? '1' : '0',
              },
              body: localFile,
            });
            data = await res.json();
          } else {
            data = await apiJson('/api/vault/restore/remote', {
              versionName: selectedVersion,
              password: restorePw,
              confirm: true,
              allowEndpointChange: allowEndpoint,
            });
          }
          setRestoreResult(data);
          if (data.ok) {
            setMessage({ kind: 'ok', text: `恢复完成！已创建本机回滚点：${data.rollbackId || '无'}` });
            setInspection(null);
            setRestorePw('');
            await loadStatus();
          } else {
            setMessage({
              kind: 'err',
              text: `恢复失败：${data.error}。${data.rolledBack ? '已自动回滚已完成的可逆修改。' : '部分修改未能回滚，请查看下方详情。'}`,
            });
          }
        } catch (err) {
          setMessage({ kind: 'err', text: err.message });
        } finally {
          setLoading(false);
        }
      };

      const handleSaveDav = async () => {
        setLoading(true);
        setMessage(null);
        try {
          const data = await apiJson('/api/vault/webdav/save', {
            url: davUrl,
            remoteDir: davDir,
            username: davUser,
            password: davPw || undefined,
            allowInsecureHttp: davAllowHttp,
            deviceLabel,
          });
          if (!data.ok) throw new Error(data.error || '保存失败');
          setDavPw('');
          applyStatus(data);
          setVersions([]);
          setVersionsLoaded(false);
          setMessage({ kind: 'ok', text: 'WebDAV 配置已保存（密码仅写入本机凭据库，不会纳入备份）。' });
        } catch (err) {
          setMessage({ kind: 'err', text: err.message });
        } finally {
          setLoading(false);
        }
      };

      const handleTestDav = async () => {
        setLoading(true);
        setMessage(null);
        try {
          const data = await apiJson('/api/vault/webdav/test', {});
          if (!data.ok) throw new Error(data.error || '测试失败');
          setMessage({ kind: 'ok', text: `WebDAV 读写测试通过：${data.baseUrl}` });
        } catch (err) {
          setMessage({ kind: 'err', text: err.message });
        } finally {
          setLoading(false);
        }
      };

      const handleRollback = async (rollbackId) => {
        if (loading || !window.confirm(text('回滚会替换当前配置。确认恢复到以下快照？', 'Rollback will replace current settings. Restore this snapshot?') + '\n' + rollbackId)) return;
        setLoading(true);
        setMessage(null);
        try {
          const data = await apiJson('/api/vault/rollbacks/restore', {
            rollbackId,
            password: restorePw,
            confirm: true,
          });
          if (!data.ok) throw new Error(data.error || '回滚失败');
          setRestorePw('');
          setMessage({ kind: 'ok', text: `已从回滚点恢复：${rollbackId}` });
          await loadStatus();
        } catch (err) {
          setMessage({ kind: 'err', text: err.message });
        } finally {
          setLoading(false);
        }
      };

      function resetPreview() {
        setInspection(null);
        setRestoreResult(null);
        setAllowEndpoint(false);
        setMessage(null);
      }

      function switchTab(next) {
        if (tab === next || loading) return;
        if (tab === 'webdav' && dirty) {
          if (!window.confirm(text('放弃尚未保存的 WebDAV 修改？', 'Discard unsaved WebDAV changes?'))) return;
          applyStatus(status);
          setDavPw('');
        }
        resetPreview();
        setLocalFile(null);
        setSelectedVersion(null);
        setRestorePw('');
        setTab(next);
      }

      const renderStorage = () => h('div', { className: 'dsh-vault-options', role: 'radiogroup', 'aria-label': tab === 'backup' ? '保存位置' : '恢复来源' },
        [true, false].map(isLocal => h('label', { key: String(isLocal), className: 'dsh-vault-option' },
          h('input', { type: 'radio', name: 'vault-storage', disabled: loading, checked: local === isLocal, onChange: () => {
            resetPreview();
            setLocal(isLocal);
            setLocalFile(null);
            setSelectedVersion(null);
          }}),
          h('span', null, h('strong', null, isLocal ? '本地文件' : 'WebDAV'),
            h('small', null, isLocal ? (tab === 'backup' ? '保存加密 ZIP 到此设备' : '从此设备选择加密 ZIP') : (status?.webdav?.configured ? '使用已配置的远端目录' : '需要先配置远端目录'))),
        )),
      );

      const renderBackupTab = () => h('div', { style: { display: 'grid', gap: 14 } },
        h('div', { className: 'dsh-vault-card' },
          h('h3', { className: 'dsh-vault-card-title' }, '保存位置'),
          renderStorage(),
          h('div', { className: 'dsh-vault-row' },
            h('label', { className: 'dsh-vault-field' },
              h('span', { className: 'dsh-vault-label' }, '备份密码（可选）'),
              h('input', {
                className: 'dsh-vault-input',
                type: 'password',
                disabled: loading,
                value: backupPw,
                autoComplete: 'new-password', placeholder: '留空使用本机密钥（仅本机可恢复）',
                onChange: (e) => setBackupPw(e.target.value),
              }),
            ),
            h('label', { className: 'dsh-vault-field' },
              h('span', { className: 'dsh-vault-label' }, '确认备份密码（可选）'),
              h('input', {
                className: 'dsh-vault-input',
                type: 'password',
                disabled: loading,
                value: backupPw2,
                autoComplete: 'new-password', placeholder: '留空则不设密码',
                onChange: (e) => setBackupPw2(e.target.value),
              }),
            ),
          ),
          h('div', { className: 'dsh-vault-hint', role: 'status', 'data-invalid': invalidPassword },
            h('strong', null, backupPw || backupPw2 ? text('密码加密 · 可跨设备恢复', 'Password protected · portable') : text('本机密钥加密 · 仅本机可恢复', 'Device key · local restore only')),
            shortPassword ? text('密码至少需要 8 个字符。', 'Use at least 8 characters.') :
              mismatch ? text('请确保两次输入的密码一致。', 'Both passwords must match.') :
              backupPw ? text('请单独保存密码，遗失后无法解密。', 'Keep the password safe. It cannot be recovered.') :
                text('如需迁移到另一台设备，请设置至少 8 位的密码。', 'Set a password of at least 8 characters to restore on another device.')),
          h('div', { className: 'dsh-vault-actions' },
            !local && !status?.webdav?.configured
              ? h('button', { className: 'dsh-vault-btn', disabled: loading, onClick: () => switchTab('webdav') }, '配置 WebDAV')
              : h('button', { className: 'dsh-vault-btn dsh-vault-btn-primary', disabled: loading || invalidPassword, onClick: local ? () => handleExport(false) : handleUpload },
                local ? (window.showSaveFilePicker ? '导出本地备份…' : '下载本地备份') : '加密并上传'),
            local && window.showSaveFilePicker && h('button', { className: 'dsh-vault-btn', disabled: loading || invalidPassword, onClick: () => handleExport(true) }, '直接下载 ZIP'),
          ),
        ),
        h('div', { className: 'dsh-vault-card' },
          h('div', { className: 'dsh-vault-row', style: { justifyContent: 'space-between' } },
            h('h3', { className: 'dsh-vault-card-title' }, '备份内容'),
            h('button', { className: 'dsh-vault-btn', disabled: loading, onClick: runInspectBackup }, '扫描当前配置'),
          ),
          preview && h(React.Fragment, null,
            h('div', { className: 'dsh-vault-grid' },
              h('div', { className: 'dsh-vault-stat' },
                h('div', { className: 'dsh-vault-stat-val' }, preview.summary.modelProviderCount),
                h('div', { className: 'dsh-vault-stat-lbl' }, '模型提供商'),
              ),
              h('div', { className: 'dsh-vault-stat' },
                h('div', { className: 'dsh-vault-stat-val' }, preview.summary.bundleCount),
                h('div', { className: 'dsh-vault-stat-lbl' }, '插件本体'),
              ),
              h('div', { className: 'dsh-vault-stat' },
                h('div', { className: 'dsh-vault-stat-val' }, preview.summary.includedSecretCount),
                h('div', { className: 'dsh-vault-stat-lbl' }, '已包含密钥值'),
              ),
              h('div', { className: 'dsh-vault-stat' },
                h('div', { className: 'dsh-vault-stat-val' }, (preview.summary.envOnlySecretCount || 0) + (preview.summary.reauthCount || 0)),
                h('div', { className: 'dsh-vault-stat-lbl' }, '仅引用/需重授权'),
              ),
            ),
            preview.profile?.secrets?.length > 0 && h('div', { className: 'dsh-vault-list' },
              preview.profile.secrets.map((s) => h('div', { key: s.id, className: 'dsh-vault-item' },
                h('div', null,
                  h('div', { className: 'dsh-vault-mono' }, s.ref || s.key),
                  h('div', { className: 'dsh-vault-sub' }, `归属：${(s.owners || []).join(', ') || '未知'}`),
                ),
                h('span', {
                  className: `dsh-vault-badge ${s.status === 'included' ? 'dsh-vault-badge-ok' : 'dsh-vault-badge-warn'}`,
                }, s.status === 'included' ? '加密保存' : (s.status === 'env-only' ? '仅环境变量引用' : (s.status === 'unreadable' ? '无法读取' : '未配置'))),
              )),
            ),
            preview.warnings?.length > 0 && h('div', { className: 'dsh-vault-alert dsh-vault-alert-warn' },
              h('ul', { className: 'dsh-vault-ul' }, preview.warnings.map((w, i) => h('li', { key: i }, w))),
            ),
          ),
        ),
      );

      const renderRestoreTab = () => h('div', { style: { display: 'flex', flexDirection: 'column', gap: 12 } },
        h('div', { className: 'dsh-vault-card' },
          h('h3', { className: 'dsh-vault-card-title' }, '恢复来源'),
          renderStorage(),
          local && h('input', { type: 'file', className: 'dsh-vault-file', accept: '.zip', 'aria-label': '选择本地备份', disabled: loading,
            onChange: e => { resetPreview(); setLocalFile(e.target.files[0] || null); } }),
          h('div', { className: 'dsh-vault-row' },
            h('label', { className: 'dsh-vault-field' },
              h('span', { className: 'dsh-vault-label' }, '备份密码（无密码备份可留空）'),
              h('input', {
                className: 'dsh-vault-input',
                type: 'password',
                value: restorePw,
                placeholder: '输入创建时的密码；无密码备份留空',
                disabled: loading, onChange: (e) => { resetPreview(); setRestorePw(e.target.value); },
              }),
            ),
            local && h('button', { className: 'dsh-vault-btn dsh-vault-btn-primary', style: { alignSelf: 'flex-end' },
              disabled: loading || !localFile, onClick: () => handleInspectLocal(localFile) }, '解密并预览'),
          ),
        ),
        !local && h('div', { className: 'dsh-vault-card' },
          h('div', { className: 'dsh-vault-row', style: { justifyContent: 'space-between' } },
            h('h3', { className: 'dsh-vault-card-title' }, 'WebDAV 历史版本'),
            status?.webdav?.configured
              ? h('button', { className: 'dsh-vault-btn', disabled: loading, onClick: loadVersions }, '刷新版本列表')
              : h('button', { className: 'dsh-vault-btn', disabled: loading, onClick: () => switchTab('webdav') }, '配置 WebDAV'),
          ),
          versions.length === 0
            ? h('div', { className: 'dsh-vault-sub' }, versionsLoaded ? text('远端目录暂无可恢复的备份。', 'No backups in the remote directory.') : status?.webdav?.configured ? '点击「刷新版本列表」查看可恢复的备份。' : '请先配置 WebDAV，或选择本地文件。')
            : h('div', { className: 'dsh-vault-list' },
              versions.map((v) => h('div', { key: v.name, className: 'dsh-vault-item' },
                h('div', null,
                  h('div', { className: 'dsh-vault-mono' }, v.name),
                  h('div', { className: 'dsh-vault-sub' }, `${formatBytes(v.size)} · ${v.lastModified || ''}`),
                ),
                h('button', {
                  className: 'dsh-vault-btn',
                  disabled: loading,
                  onClick: () => handleInspectRemote(v.name),
                }, '解密并预览'),
              )),
            ),
        ),
        inspection && h('div', { className: 'dsh-vault-card' },
          h('h3', { className: 'dsh-vault-card-title' }, `恢复预览（${selectedVersion || localFile?.name || ''}）`),
          inspection.manifest?.keyMode === 'local' && h('div', { className: 'dsh-vault-sub' },
            '此备份未设置密码：使用制作设备的本机密钥加密，仅持有该密钥的这台设备可恢复。'),
          h('div', { className: 'dsh-vault-sub' }, `来源设备：${inspection.manifest?.deviceLabel} · 时间：${inspection.manifest?.createdAt} · DSH：${inspection.manifest?.dshVersion}`),
          inspection.changes?.length > 0 && h('ul', { className: 'dsh-vault-ul' },
            inspection.changes.map((c, i) => h('li', { key: i }, c)),
          ),
          inspection.warnings?.length > 0 && h('div', { className: 'dsh-vault-alert dsh-vault-alert-warn' },
            h('ul', { className: 'dsh-vault-ul' }, inspection.warnings.map((w, i) => h('li', { key: i }, w))),
          ),
          (inspection.endpointChanges || []).length > 0 && h('label', { className: 'dsh-vault-check' },
            h('input', { type: 'checkbox', disabled: loading, checked: allowEndpoint, onChange: (e) => setAllowEndpoint(e.target.checked) }),
            '我已核对并确认上述 API 端点变更安全',
          ),
          h('div', { className: 'dsh-vault-row' },
            h('button', { className: 'dsh-vault-btn dsh-vault-btn-primary', disabled: loading || needsEndpointApproval, onClick: handleConfirmRestore }, '确认恢复（将自动创建回滚点）'),
            h('button', { className: 'dsh-vault-btn', disabled: loading, onClick: resetPreview }, '取消'),
          ),
        ),
        restoreResult && h('div', { className: `dsh-vault-alert ${restoreResult.ok ? 'dsh-vault-alert-ok' : 'dsh-vault-alert-err'}` },
          h('div', null, restoreResult.ok ? '恢复已执行完毕。' : `恢复失败: ${restoreResult.error}`),
          restoreResult.restartRequired?.length > 0 && h('div', null, `需重启项：${restoreResult.restartRequired.join('；')}`),
          restoreResult.reauthNeeded?.length > 0 && h('div', null, `需重新授权：${restoreResult.reauthNeeded.map((r) => r.key).join(', ')}`),
          restoreResult.rollbackFailures?.length > 0 && h('div', null, `未能回滚项：${restoreResult.rollbackFailures.join('；')}`),
        ),
      );

      const renderRollbacksTab = () => h('div', { className: 'dsh-vault-card' },
        h('h3', { className: 'dsh-vault-card-title' }, '本机加密回滚点'),
        h('div', { className: 'dsh-vault-sub' }, '每次恢复前都会自动在本机生成加密回滚快照。新版回滚点使用本机密钥加密，可直接留空；旧版回滚点请输入当时使用的备份密码：'),
        h('input', {
          className: 'dsh-vault-input',
          type: 'password',
          value: restorePw,
          disabled: loading, 'aria-label': text('回滚点密码', 'Snapshot password'),
          placeholder: '回滚点密码（无密码回滚可留空）',
          onChange: (e) => setRestorePw(e.target.value),
        }),
        (!status?.rollbacks || status.rollbacks.length === 0)
          ? h('div', { className: 'dsh-vault-sub' }, '暂无本机回滚点。')
          : h('div', { className: 'dsh-vault-list' },
            status.rollbacks.map((r) => h('div', { key: r.id, className: 'dsh-vault-item' },
              h('div', null,
                h('div', { className: 'dsh-vault-mono' }, r.id),
                h('div', { className: 'dsh-vault-sub' }, `${formatBytes(r.size)} · ${r.createdAt}`),
              ),
              h('button', { className: 'dsh-vault-btn dsh-vault-btn-danger', disabled: loading, onClick: () => handleRollback(r.id) }, '回滚到此快照'),
            )),
          ),
      );

      const renderWebdavTab = () => h('fieldset', { className: 'dsh-vault-card dsh-vault-editor', disabled: loading || initializing || !status },
        h('h3', { className: 'dsh-vault-card-title' }, 'WebDAV 服务器配置'),
        h('div', { className: 'dsh-vault-row' },
          h('label', { className: 'dsh-vault-field' },
            h('span', { className: 'dsh-vault-label' }, 'WebDAV 地址（默认坚果云，可改）'),
            h('input', { className: 'dsh-vault-input', value: davUrl, placeholder: status?.webdav?.defaultUrl || 'https://dav.jianguoyun.com/dav/', onChange: (e) => setDavUrl(e.target.value) }),
          ),
          h('label', { className: 'dsh-vault-field' },
            h('span', { className: 'dsh-vault-label' }, '备份目录'),
            h('input', { className: 'dsh-vault-input', value: davDir, placeholder: '/dsh-vault', onChange: (e) => setDavDir(e.target.value) }),
          ),
        ),
        h('div', { className: 'dsh-vault-row' },
          h('label', { className: 'dsh-vault-field' },
            h('span', { className: 'dsh-vault-label' }, '账号'),
            h('input', { className: 'dsh-vault-input', value: davUser, placeholder: 'WebDAV 用户名', onChange: (e) => setDavUser(e.target.value) }),
          ),
          h('label', { className: 'dsh-vault-field' },
            h('span', { className: 'dsh-vault-label' }, status?.webdav?.hasPassword ? `应用密码（已保存：${status.webdav.passwordPreview}，留空保持不变）` : '应用密码'),
            h('input', { className: 'dsh-vault-input', type: 'password', value: davPw, placeholder: '留空不修改已存密码', onChange: (e) => setDavPw(e.target.value) }),
          ),
        ),
        h('div', { className: 'dsh-vault-row' },
          h('label', { className: 'dsh-vault-field' },
            h('span', { className: 'dsh-vault-label' }, '设备名称'),
            h('input', { className: 'dsh-vault-input', value: deviceLabel, onChange: (e) => setDeviceLabel(e.target.value) }),
          ),
        ),
        h('label', { className: 'dsh-vault-check' },
          h('input', { type: 'checkbox', checked: davAllowHttp, onChange: (e) => setDavAllowHttp(e.target.checked) }),
          '允许非本机 HTTP（仅建议可信内网使用）',
        ),
        h('div', { className: 'dsh-vault-sub' },
          '坚果云 WebDAV 默认地址为 https://dav.jianguoyun.com/dav/；账号填登录邮箱，密码填坚果云「安全设置」中生成的应用密码（不是登录密码）。'),
        dirty && h('div', { className: 'dsh-vault-hint', role: 'status' }, text('更改尚未保存。请先保存，再测试读写。', 'Save changes before testing the connection.')),
        h('div', { className: 'dsh-vault-actions' },
          h('button', { className: 'dsh-vault-btn dsh-vault-btn-primary', disabled: loading, onClick: handleSaveDav }, '保存配置'),
          h('button', { className: 'dsh-vault-btn', disabled: loading || dirty || !saved?.configured, onClick: handleTestDav }, '测试读写'),
        ),
      );

      return h('div', { className: 'dsh-vault' },
        h('div', { className: 'dsh-vault-head' },
          h('div', null,
            h('h2', { className: 'dsh-vault-title' }, '备份与恢复'),
            h('p', { className: 'dsh-vault-sub' }, '加密保存模型配置、插件和可迁移密钥。恢复前可预览变更。'),
          ),
          !local && status?.lastBackup && h('span', { className: 'dsh-vault-badge dsh-vault-badge-ok' }, `上次上传：${status.lastBackup.versionName}`),
        ),
        h('div', { className: 'dsh-vault-tabs', role: 'group', 'aria-label': '备份与恢复' },
          [['backup', '创建备份'], ['restore', '恢复'], ['rollbacks', `回滚点 (${status?.rollbackCount || 0})`], ['webdav', 'WebDAV 设置']].map(([id, label]) =>
            h('button', { key: id, className: `dsh-vault-tab ${tab === id ? 'active' : ''}`, 'aria-pressed': tab === id, disabled: loading, onClick: () => switchTab(id) }, label)),
        ),
        (loading || initializing) && h('div', { className: 'dsh-vault-progress', role: 'progressbar', 'aria-label': text('处理中', 'Working') }, h('div', { className: 'dsh-vault-progress-bar' })),
        message && h('div', { role: message.kind === 'err' ? 'alert' : 'status',
          className: `dsh-vault-alert ${message.kind === 'ok' ? 'dsh-vault-alert-ok' : message.kind === 'warn' ? 'dsh-vault-alert-warn' : 'dsh-vault-alert-err'}`,
        }, message.text),
        !initializing && !status && h('button', { className: 'dsh-vault-btn', disabled: loading, onClick: () => {
          setInitializing(true);
          setMessage(null);
          loadStatus().finally(() => setInitializing(false));
        } }, text('重新读取状态', 'Retry loading status')),
        tab === 'backup' && renderBackupTab(),
        tab === 'restore' && renderRestoreTab(),
        tab === 'rollbacks' && renderRollbacksTab(),
        tab === 'webdav' && renderWebdavTab(),
      );
    }

    const fmtCount = (value) => {
      if (value === null || value === undefined) return '—';
      const n = Number(value) || 0;
      return Math.abs(n) >= 1e9 ? (n / 1e9).toFixed(2) + 'B'
        : Math.abs(n) >= 1e6 ? (n / 1e6).toFixed(2) + 'M'
        : Math.abs(n) >= 1e3 ? (n / 1e3).toFixed(1) + 'K' : String(Math.round(n));
    };
    const fmtMs = (v) => v === null || v === undefined ? '—' : (Number(v) / 1000).toFixed(2) + 's';
    const consoleField = (label, value, onChange, opts = {}) =>
      h('label', { className: 'dsh-vault-field', key: label },
        h('span', { className: 'dsh-vault-label' }, label),
        h('input', { className: 'dsh-vault-input', value, onChange: e => onChange(e.target.value),
          type: opts.type || 'text', placeholder: opts.placeholder || '', step: opts.step, min: opts.min }));

    const consolePaths = {
      overview: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
      logs: 'M4 5h1m4 0h11M4 12h1m4 0h11M4 19h1m4 0h11',
      pricing: 'M3 3h9l10 10-9 9L3 12zM8 8h.5',
      devices: 'M13 17H3V4h16v4M6 21h6m-3 0v-4M15 11h7v10h-7z',
      backup: 'M4 9a8.5 8.5 0 1 1 0 7M4 4v5h5M12 8v5l3 2',
      tokens: 'M12 3l10 5-10 5L2 8zM2 12l10 5 10-5M2 16l10 5 10-5',
      requests: 'M2 13h5l3-10 4 18 3-8h5',
      cost: 'M3 6h18v14H3zM3 6l14-4v4M21 11h-6v5h6',
    };
    function consoleIcon(id, className) {
      return h('svg', { className, 'aria-hidden':true, viewBox:'0 0 24 24', fill:'none', stroke:'currentColor', strokeWidth:1.8, strokeLinejoin:'round', strokeLinecap:'round' }, h('path',{ d:consolePaths[id] }));
    }

    function ConsoleSection({ locale }) {
      const [vaultDirty, setVaultDirty] = useState(false);
      const [vaultBusy, setVaultBusy] = useState(false);
      const text = (zh, en) => locale?.getLocale().active.startsWith('en') ? en : zh;
      const [tab, setTab] = useState('overview');
      const [period, setPeriod] = useState('7d');
      const [filter, setFilter] = useState('local');
      const [selected, setSelected] = useState([]);
      const [stats, setStats] = useState(null);
      const [logs, setLogs] = useState([]);
      const [logTotal, setLogTotal] = useState(0);
      const [logPage, setLogPage] = useState(0);
      const [logQuery, setLogQuery] = useState('');
      const [debouncedQuery, setDebouncedQuery] = useState('');
      const [logStatus, setLogStatus] = useState('');
      const [prices, setPrices] = useState([]);
      const [peers, setPeers] = useState([]);
      const [identity, setIdentity] = useState(null);
      const [lan, setLan] = useState(null);
      const [lanSubnetInput, setLanSubnetInput] = useState('');
      const [lanAllowEndpoint, setLanAllowEndpoint] = useState({});
      const [saving, setSaving] = useState(false);
      const [error, setError] = useState('');
      const [message, setMessage] = useState('');
      const emptyPrice = {
        provider: '', model: '', inputPrice: '', outputPrice: '',
        cacheReadPrice: '', cacheWritePrice: '', currency: 'USD',
        peakStart: '', peakEnd: '', peakTimezone: 'Asia/Shanghai', peakMultiplier: '1',
      };
      const [price, setPrice] = useState(emptyPrice);
      const [editingRule, setEditingRule] = useState('');
      const pricingFormRef = React.useRef(null);
      const [peer, setPeer] = useState({ id: '', name: '', url: '', token: '', accessToken: '' });
      const currentDevice = filter === 'custom' ? selected.join(',') : filter;

      useEffect(() => {
        const timer = setTimeout(() => setDebouncedQuery(logQuery), 250);
        return () => clearTimeout(timer);
      }, [logQuery]);

      const showFilters = tab === 'overview' || tab === 'logs';
      const emptySelection = showFilters && !currentDevice;
      const latest = React.useRef(0);
      const hasOverviewRef = React.useRef(false);
      const [refreshing, setRefreshing] = useState(false);
      const load = useCallback(async (forceOverview = false) => {
        if (tab === 'backup') return;
        const ticket = ++latest.current;
        setRefreshing(true);
        try {
          if (forceOverview || tab === 'overview' || tab === 'devices' || !hasOverviewRef.current) {
            const params = new URLSearchParams({ period, device: currentDevice || 'local' });
            const result = await apiJson('/api/console/overview?' + params);
            if (ticket !== latest.current) return;
            if (!result.ok) throw new Error(result.error || '无法读取统计');
            hasOverviewRef.current = true;
            setStats(result);
          }
          if (tab === 'logs' && currentDevice) {
            const logParams = new URLSearchParams({period,device:currentDevice,limit:'50',offset:String(logPage*50)});
            if (debouncedQuery) logParams.set('q',debouncedQuery);
            if (logStatus) logParams.set('status',logStatus);
            const data = await apiJson('/api/console/requests?' + logParams);
            if (ticket !== latest.current) return;
            if (!data.ok) throw new Error(data.error || '读取失败，请重试');
            setLogs(data.requests || []);
            setLogTotal(data.total || 0);
          }
          if (tab === 'pricing') {
            const data = await apiJson('/api/console/pricing');
            if (ticket !== latest.current) return;
            if (!data.ok) throw new Error(data.error || '读取失败，请重试');
            setPrices(data.prices || []);
          }
          if (tab === 'devices') {
            const [data, lanData] = await Promise.all([
              apiJson('/api/console/peers'),
              apiJson('/api/console/lan/state'),
            ]);
            if (ticket !== latest.current) return;
            if (!data.ok) throw new Error(data.error || '读取失败，请重试');
            setPeers(data.peers || []);
            if (!lanData.ok) throw new Error(lanData.error || '读取局域网状态失败');
            setLan(lanData);
            if (Array.isArray(lanData.peers)) setPeers(lanData.peers);
          }
          setError('');
        } catch (e) {
          if (ticket === latest.current) setError(e.message);
        } finally {
          if (ticket === latest.current) setRefreshing(false);
        }
      }, [period, currentDevice, tab, logPage, debouncedQuery, logStatus]);

      useEffect(() => {
        if (tab === 'backup') return;
        load();
        const timer = setInterval(load, tab === 'devices' ? 4000 : 20000);
        return () => { latest.current++; clearInterval(timer); };
      }, [load]);

      async function mutate(path, payload, next, doneText = '操作完成') {
        setSaving(true); setError(''); setMessage('');
        try {
          const data = await apiJson(path, payload);
          if (!data.ok) throw new Error(data.error || '操作失败');
          if (next) next(data);
          setMessage(typeof doneText === 'function' ? doneText(data) : doneText);
          await load();
        } catch (e) { setError(e.message); }
        finally { setSaving(false); }
      }

      const summary = stats?.summary || {};
      const devices = stats?.devices || [];
      const total = Number(summary.totalTokens || 0);
      const cached = Number(summary.cacheReadTokens || 0);
      const totalInput = Number(summary.inputTokens || 0) + cached + Number(summary.cacheWriteTokens || 0);
      const successDenom = Number(summary.successes || 0) + Number(summary.failures || 0);
      const [metric, setMetric] = useState('tokens');
      const note = text => h('span', { className:'dv-note' }, text);
      const percent = (part, base) => base ? (100 * part / base).toFixed(1) + '%' : '—';
      const exact = n => Number(n || 0).toLocaleString();
      const costs = stats?.costByCurrency || [];
      const trend = stats?.trend || [];
      const interrupted = trend.reduce((sum, row) => sum + row.interrupted, 0);
      const success = percent(summary.successes, successDenom);
      const cacheShare = percent(cached, totalInput);

      function renderTotals() {
        const amount = costs.map(c => h('strong', {key:c.currency},
          h('small', null, c.currency + ' '), Number(c.total).toFixed(4)));
        const stat = (id, title, value, hint) => h('div', {className:'dv-total'},
          h('span',{className:'dv-note'},consoleIcon(id,'dv-metric-icon'),title), value, h('div', {className:'dv-note'}, hint));
        return h('div', {className:'dv-totals'},
          stat('tokens','总 Token', h('strong', {title:exact(total)}, fmtCount(total)),
            summary.unknownUsageRequests ? exact(summary.unknownUsageRequests) + ' 次用量不完整' : '缓存读取占输入 ' + cacheShare),
          stat('requests','请求次数', h('strong', {title:exact(summary.requests)}, fmtCount(summary.requests)), '成功率（不含中断）' + success),
          stat('cost','估算费用', costs.length ? amount : h('strong', null, '—'),
            summary.unpricedRequests ? exact(summary.unpricedRequests) + ' 次未定价' : '已定价请求合计'));
      }

      function plot(rows, series, format, title) {
        const grouped = metric === 'latency';
        const points = rows.map(row => {
          const values = series.map(([field]) => row[field]);
          const peak = grouped ? Math.max(...values) : values.reduce((sum, n) => sum + n, 0);
          const label = series.map(([,name], i) => name + ' ' + (values[i] == null ? '—' : format(values[i])));
          const time = Date.parse(row.day.replace(' ', 'T') + (row.day.length === 10 ? 'T00:00' : '') + 'Z');
          return {day:row.day, time, values, peak, title:[row.day + ' UTC', ...label].join(' · ')};
        });
        const max = points.reduce((peak,p) => Math.max(peak,p.peak),0);
        if (!points.some(p => p.values.some(n => n != null))) {
          return h('div',{className:'dv-empty',key:title}, '暂无' + title + '记录');
        }
        const first = points[0], last = points.at(-1);
        const daily = first.day.length === 10;
        const granularity = daily ? '日' : period === '1d' ? '小时' : '分钟';
        if (points.length === 1) {
          return h('div',{className:'dv-single',key:title},note(first.day + ' UTC · 按' + granularity + '汇总'),
            series.map(([field,label,color],i) => h('div',{className:'dv-between',key:field},
              h('span',null,h('i',{className:'dv-key',style:{background:color}}),label),
              first.values[i] == null ? '—' : format(first.values[i]))));
        }
        const step = daily ? 86400000 : period === '1d' ? 3600000 : 60000;
        const span = last.time - first.time + step;
        const height = value => (100 * value / (max || 1)) + '%';
        const column = p => h('div', {key:p.day,className:'dv-slot',title:p.title,
          style:{left:100 * (p.time - first.time) / span + '%',width:100 * step / span + '%'}},
          h('div', {className:'dv-column',style:{height:height(p.peak), flexDirection:grouped?'row':'column-reverse',alignItems:grouped?'end':'stretch'}},
            series.map(([field,,color], i) => h('div', {key:field,style:{background:color,
              ...(grouped ? {width:'50%',height:100 * p.values[i] / (p.peak || 1) + '%'} : {flex:(p.values[i] || 0) / (p.peak || 1)})}}))));
        return h('div', {key:title},
          h('div', {className:'dv-between dv-note',style:{marginTop:14}},
            h('div', {className:'dsh-vault-row'}, series.map(([field,name,color]) => h('span',{key:field},
              h('i',{className:'dv-key',style:{background:color}}), name))), '峰值 ' + format(max)),
          h('div',{className:'dv-plot'},points.map(column)),
          h('div',{className:'dv-between dv-note'},h('span',null,first.day),h('span',null,last.day)),
          h('details',{className:'dv-plot-details',style:{marginTop:8}},h('summary',{className:'dv-note'},
            '按' + granularity + '明细 · UTC · 仅列出有记录的时段'),
            h('div',{style:{maxHeight:190,overflow:'auto'}},points.map(p=>h('div',{key:p.day,style:{padding:'5px 0'}},p.title)))));
      }

      function renderTrend() {
        const blue = 'var(--blue)', violet = 'var(--dsw-alias-chart-tools)', neutral = 'var(--dsw-alias-chart-system)';
        const charts = {
          tokens: ['Token', [['cachedTokens','缓存读写',neutral],['inputTokens','普通输入',blue],['outputTokens','输出',violet]], exact],
          requests: ['请求', [['successes','成功',blue],['failures','失败','var(--dsw-alias-state-error-primary)'],['interrupted','中断',neutral]], exact],
          latency: ['延迟', [['avgMs','平均耗时',blue],['ttftMs','首 Token',violet]], fmtMs],
          cost: ['费用'],
        };
        const [title, series, format] = charts[metric];
        return h(React.Fragment, null,
          h('div',{className:'dv-between'},h('h3',{className:'dsh-vault-card-title'},'使用趋势'),
            h('div',{className:'dv-toggle',role:'group','aria-label':'趋势指标'},Object.entries(charts).map(([key,[label]]) =>
              h('button',{key,'aria-pressed':metric===key,onClick:()=>setMetric(key)},label)))),
          metric !== 'cost' ? plot(trend,series,format,title) : costs.length ? costs.map(({currency}) =>
            plot(stats.costTrend.filter(row=>row.currency===currency), [['cost',currency,blue]], n=>Number(n).toFixed(4),currency)) :
            h('div',{className:'dv-empty'},'暂无已定价请求。可在「定价」中设置模型价格。'));
      }

      function breakdown(title, hint, ...children) {
        return h('details',null,h('summary',null,h('span',{className:'dv-summary-title'},title),note(hint)),h('div',{className:'dv-body'},...children));
      }
      function ranking(rows, denominator) {
        return rows.map(([name,value,extra]) => h('div',{key:name},
          h('div',{className:'dv-between'},name,note((extra ? extra + ' · ' : '') + exact(value) + ' Token · ' + percent(value,denominator))),
          h('div',{className:'dv-track'},h('div',{style:{width:denominator ? percent(value,denominator) : '0%'}}))));
      }
      function heatmap() {
        const heat = stats.heatmap || [];
        const peak = Math.max(1,...heat.map(row=>row.requests));
        const hours = Array.from({length:24},(_,hour)=>hour);
        return h('div',{className:'dv-heat'},h('span'),[0,4,8,12,16,20].map(hour=>h('span',{key:hour,className:'dv-heat-hour'},hour)),
          [...'日一二三四五六'].map((day,d)=>h(React.Fragment,{key:day},h('span',null,day),hours.map(hour=>{
            const count = heat.find(row=>row.weekday===d && row.hour===hour)?.requests || 0;
            return h('div',{key:hour,title:'周'+day+' '+hour+':00 · '+count+' 次',style:{height:'clamp(12px,3cqw,22px)',borderRadius:3,
              background:count?'var(--blue)':'var(--soft)',opacity:count ? .2+.8*count/peak : 1}});
          }))));
      }
      function renderOverview() {
        if (!stats?.summary) return !error && h('div',{className:'dv-empty',role:'status'},'正在读取统计…');
        if (!summary.requests) return h('div',{className:'dv-empty dv-panel'},'当前范围暂无请求。试试更长的时间范围或其他设备。');
        const pair = (name,value) => h('div',{className:'dv-between'},note(name),value);
        const models = stats.models || [];
        return h(React.Fragment,null,
          h('section',{className:'dv-panel'},renderTotals(),renderTrend()),
          h('div',{className:'dv-breakdown'},
            breakdown('Token 构成','输入 '+fmtCount(totalInput)+' · 输出 '+fmtCount(summary.outputTokens),
              ranking([['普通输入',summary.inputTokens],['缓存读取',cached],['缓存写入',summary.cacheWriteTokens],['输出',summary.outputTokens]],total),
              pair('缓存读取占全部输入',cacheShare)),
            breakdown('请求与性能','平均耗时 '+fmtMs(summary.avgMs),
              pair('成功 / 失败 / 中断',[summary.successes,summary.failures,interrupted].map(exact).join(' / ')),
              pair('失败率（不含中断）',percent(summary.failures,successDenom)),pair('首 Token 平均耗时',fmtMs(summary.avgTtftMs)),
              pair('P50 / P95 / P99 延迟',[summary.p50Ms,summary.p95Ms,summary.p99Ms].map(fmtMs).join(' / ')),
              pair('输出速度',summary.outputTps == null ? '—' : summary.outputTps.toFixed(1)+' tok/s')),
            breakdown('模型用量排行',models[0]?.model,ranking(models.map(m=>[m.provider+' / '+m.model,m.tokens,exact(m.requests)+' 次']),total)),
            breakdown('设备用量与活跃时段',stats.deviceUsage.length+' 台设备',
              ranking(stats.deviceUsage.map(r=>[devices.find(d=>d.id===r.device_id)?.name || r.device_id,r.tokens]),total),
              note('请求热力图 · 主机本地时间 · 颜色越深请求越多'),heatmap())));
      }

      async function exportData(format) {
        setSaving(true); setError(''); setMessage('');
        try {
          const params = new URLSearchParams({period,device:currentDevice});
          if (logQuery) params.set('q',logQuery);
          if (logStatus) params.set('status',logStatus);
          const data = await apiJson('/api/console/export?' + params);
          if (!data.ok) throw new Error(data.error || '导出失败');
          const rows = data.rows || [];
          let body, mime;
          if (format==='json') {
            body=JSON.stringify(rows,null,2); mime='application/json';
          } else {
            const columns=['created_at','device_id','session_id','event_id','provider','model','status',
              'input_tokens','output_tokens','cache_read_tokens','cache_write_tokens','reasoning_tokens',
              'duration_ms','ttft_ms','cost','currency','error'];
            const cell = value => {
              let s=value===null||value===undefined?'':String(value);
              if (/^[=+@\-\t\r]/.test(s)) s="'"+s;
              return '"'+s.replace(/"/g,'""')+'"';
            };
            body='\ufeff'+columns.join(',')+'\n'+rows.map(r=>columns.map(k=>cell(r[k])).join(',')).join('\n');
            mime='text/csv;charset=utf-8';
          }
          const url=URL.createObjectURL(new Blob([body],{type:mime}));
          const link=document.createElement('a');
          link.href=url; link.download='dsh-console-'+new Date().toISOString().slice(0,10)+'.'+format;
          document.body.appendChild(link);link.click();link.remove();
          setTimeout(()=>URL.revokeObjectURL(url),1000);
          if (data.truncated) setMessage('已导出最近 20000 条匹配记录。如需完整历史，请缩小时间范围分批导出。');
        } catch(e) { setError(e.message); }
        finally { setSaving(false); }
      }

      const fmtShortTime = (date) => {
        const pad = n => String(n).padStart(2, '0');
        const now = new Date();
        const prefix = date.getFullYear() === now.getFullYear() ? '' : date.getFullYear() + '/';
        return `${prefix}${pad(date.getMonth() + 1)}/${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
      };
      const statusLabels = {success:'成功', failed:'失败', interrupted:'中断'};
      function requestRow(row) {
        const device = devices.find(d => d.id === row.device_id)?.name || row.device_id;
        const time = new Date(row.created_at);
        const tokens = row.input_tokens == null || row.output_tokens == null ? '未完整上报' :
          fmtCount(row.input_tokens + row.output_tokens + (row.cache_read_tokens || 0) + (row.cache_write_tokens || 0)) + ' Token';
        const fee = row.cost == null ? '费用未知' : [row.currency, Number(row.cost).toFixed(5)].join(' ');
        const key = JSON.stringify([row.device_id,row.session_id,row.event_id]);
        return h('details',{key,className:'dv-request'},
          h('summary',null,
            h('div',{className:'dv-req-row dv-req-head'},
              h('span',{className:'dv-model',title:row.model},row.model),
              h('span',{className:'dv-status','data-state':row.status},statusLabels[row.status] || row.status)),
            h('div',{className:'dv-req-row dv-req-meta'},
              h('span',{className:'dv-source'},row.provider + ' · ' + device),
              h('time',{dateTime:time.toISOString(),title:time.toLocaleString()},fmtShortTime(time))),
            h('div',{className:'dv-req-row dv-req-nums'},
              h('span',{className:'dv-usage'},tokens),
              h('span',{className:'dv-duration'},fmtMs(row.duration_ms)),
              h('span',{className:'dv-cost'},fee))),
          h('dl',{className:'dv-request-info'},[
            ['模型',row.provider+' / '+row.model],['设备',device],['设备 ID',row.device_id],
            ['会话 ID',row.session_id],['事件 ID',row.event_id],['时间 UTC',time.toISOString()],
            ['输入',row.input_tokens],['输出',row.output_tokens],['缓存读取',row.cache_read_tokens],
            ['缓存写入',row.cache_write_tokens],['推理',row.reasoning_tokens],
            ['耗时 (ms)',row.duration_ms],['首 Token (ms)',row.ttft_ms],
            ['估算费用',row.cost == null ? '未知' : [row.currency,row.cost].join(' ')],
            ...(row.error ? [['错误',row.error]] : []),
          ].map(([name,value])=>h('div',{key:name},h('dt',null,name),h('dd',null,String(value ?? '—'))))));
      }

      function renderLogs() {
        const pages = Math.max(1,Math.ceil(logTotal/50));
        return h('section',{className:'dv-logs'},
          h('div',{className:'dv-between'},
            h('h3',{className:'dsh-vault-card-title'},'请求明细 ',note(exact(logTotal)+' 条')),
            h('select',{className:'dsh-vault-input dv-export','aria-label':'导出请求明细',value:'',disabled:saving,
              onChange:e=>{ if (e.target.value) exportData(e.target.value); }},
              h('option',{value:'',disabled:true},saving?'导出中…':'导出'),
              h('option',{value:'csv'},'导出 CSV'),h('option',{value:'json'},'导出 JSON'))),
          h('div',{className:'dv-search'},
            h('input',{type:'search',className:'dsh-vault-input',value:logQuery,'aria-label':'搜索模型、供应商或会话 ID',
              placeholder:'模型、供应商或会话 ID',onChange:e=>{setLogPage(0);setLogQuery(e.target.value);}}),
            h('select',{className:'dsh-vault-input',value:logStatus,'aria-label':'请求状态',
              onChange:e=>{setLogPage(0);setLogStatus(e.target.value);}},
              h('option',{value:''},'全部状态'),Object.entries(statusLabels).map(([v,l])=>h('option',{value:v,key:v},l)))),
          note('仅记录元信息，不保存 Prompt、回复正文和 API Key。'),
          h('div',{className:'dv-requests','aria-busy':refreshing},logs.length ? logs.map(requestRow) :
            !error && h('div',{className:'dv-empty',role:'status'},refreshing?'正在读取请求…':'没有匹配的请求')),
          h('div',{className:'dv-pages'},
            h('button',{className:'dsh-vault-btn',disabled:logPage===0,onClick:()=>setLogPage(p=>p-1)},'上一页'),
            note((logPage+1)+' / '+pages),
            h('button',{className:'dsh-vault-btn',disabled:logPage+1>=pages,onClick:()=>setLogPage(p=>p+1)},'下一页')));
      }

      function renderPricing() {
        const field = (label, key, opts={}) => consoleField(label, price[key],
          value => setPrice(p=>({...p,[key]:value})), opts);
        return h('div', { style: { display: 'grid', gap: 12 } },
          h('div', { className: 'dsh-vault-card', ref: pricingFormRef },
            h('div', { className: 'dv-between' },
              h('h3', { className: 'dsh-vault-card-title' }, '模型定价 · 每 100 万 Token'),
              editingRule && h('button', { className: 'dsh-vault-btn', type: 'button', onClick: () => { setEditingRule(''); setPrice(emptyPrice); } }, '取消编辑')),
            editingRule && h('div', { className: 'dsh-vault-alert', role: 'status' }, '正在编辑：' + editingRule),
            h('div', { className: 'dsh-vault-grid' },
              field('供应商','provider'), field('模型 ID','model'),
              field('普通输入价格','inputPrice',{type:'number',step:'any',min:0}),
              field('输出价格','outputPrice',{type:'number',step:'any',min:0}),
              field('缓存读取价格','cacheReadPrice',{type:'number',step:'any',min:0}),
              field('缓存写入价格','cacheWritePrice',{type:'number',step:'any',min:0}),
              field('币种','currency'),
              field('峰价倍率','peakMultiplier',{type:'number',step:'any',min:0}),
              field('峰价开始（HH:MM）','peakStart'),
              field('峰价结束（HH:MM）','peakEnd'),
              field('峰价时区（如 Asia/Shanghai）','peakTimezone')),
            h('div', { className: 'dsh-vault-sub' }, '输入 Token 与缓存 Token 分开计算；峰谷按模型指定时区计算。未配置价格不显示为零费用。价格更新只影响之后新增的记录。'),
            h('button', { className:'dsh-vault-btn dsh-vault-btn-primary', disabled:saving || !price.provider || !price.model || price.inputPrice==='' || price.outputPrice==='',
              onClick:()=>mutate('/api/console/pricing/save',price, data=>{ setPrices(data.prices||[]); setEditingRule(''); }) }, '保存定价')),
          h('div', { className:'dsh-vault-card' }, h('h3', { className:'dsh-vault-card-title' }, '现有规则'),
            prices.length ? prices.map(p=>h('div',{key:p.provider+':'+p.model,className:'dsh-vault-item'},
              h('div',null,h('strong',null,p.provider+' / '+p.model),
                h('div',{className:'dsh-vault-sub'},p.currency+' · 输入 '+p.input_price+' / 输出 '+p.output_price+' / 缓存读 '+(p.cache_read_price??'按普通输入价'))),
              h('button',{className:'dsh-vault-btn',onClick:()=>{
                setPrice({provider:p.provider,model:p.model,inputPrice:String(p.input_price),
                  outputPrice:String(p.output_price),cacheReadPrice:p.cache_read_price===null?'':String(p.cache_read_price),
                  cacheWritePrice:p.cache_write_price===null?'':String(p.cache_write_price),currency:p.currency,
                  peakStart:p.peak_start||'',peakEnd:p.peak_end||'',peakTimezone:p.peak_timezone||'UTC',
                  peakMultiplier:String(p.peak_multiplier)});
                setEditingRule(p.provider+' / '+p.model);
                const behavior = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches ? 'auto' : 'smooth';
                pricingFormRef.current?.scrollIntoView?.({ behavior, block: 'start' });
              }},'编辑')))
              : h('div',{className:'dsh-vault-sub'},'尚未配置价格规则')) );
      }

      function renderDevices() {
        const field = (label, key, opts={})=>consoleField(label,peer[key],value=>setPeer(p=>({...p,[key]:value})),opts);
        const lanInfo = lan || {};
        const discovered = (lanInfo.discovered || []).filter(d => d.id !== lanInfo.self?.id);
        const incomingPairs = lanInfo.pendingIncoming || [];
        const configOffers = lanInfo.configOffers || [];
        const pairStatus = {
          requesting: '正在发送请求', pending: '等待对方确认', approved: '正在完成配对',
          done: '已完成', rejected: '对方已拒绝', expired: '已过期', error: '请求失败',
        };
        const configStatus = {
          pending: '等待本机确认', applying: '正在应用', applied: '已应用',
          rejected: '已拒绝', failed: '失败', expired: '已过期', error: '请求失败',
        };
        const outgoingConfigStatus = {
          pending: '等待对方确认', applying: '对方正在应用', applied: '已应用',
          rejected: '对方已拒绝', failed: '对方应用失败', expired: '已过期', error: '请求失败',
        };
        const textList = (title, items) => items?.length ? h('details', null,
          h('summary', { className: 'dsh-vault-sub' }, title),
          h('ul', { className: 'dsh-vault-ul' }, items.map((item, i) => h('li', { key: i }, item)))) : null;
        const lanCard = h('div',{className:'dsh-vault-card'},
          h('div',{className:'dsh-vault-row',style:{justifyContent:'space-between'}},
            h('div',null,
              h('h3',{className:'dsh-vault-card-title'},'局域网互联'),
              h('div',{className:'dsh-vault-sub'},'自动发现同网段与指定私有网段中的 DSH Console；EasyTier / Tailscale 等虚拟网卡按网卡实际私有网段扫描。互联需对方确认。')),
            h('button',{className:'dsh-vault-btn',disabled:saving||!lanInfo.running,
              onClick:()=>mutate('/api/console/lan/scan',{},d=>setLan(d),'已触发局域网扫描')},'扫描局域网')),
          h('div',{className:'dsh-vault-alert dsh-vault-alert-warn'},
            '局域网发现与互联走 HTTP，不是 TLS。请只在可信局域网或私有组网中使用；如需关闭，请在启动 DSH 前设置 DSH_CONSOLE_LAN=0。'),
          lanInfo.error && h('div',{className:'dsh-vault-alert dsh-vault-alert-err'},lanInfo.error),
          lanInfo.discoveryError && h('div',{className:'dsh-vault-alert dsh-vault-alert-warn'},'局域网发现未启动：'+lanInfo.discoveryError),
          lanInfo.configError && h('div',{className:'dsh-vault-alert dsh-vault-alert-warn'},lanInfo.configError),
          !lanInfo.running && !lanInfo.error && h('div',{className:'dsh-vault-sub'},'正在启动局域网桥接…'),
          h('div',{className:'dsh-vault-sub'},
            '本机局域网地址：' + ((lanInfo.localAddresses||[]).join('、') || '无可用的私有 IPv4 地址')),
          h('div',{className:'dsh-vault-sub'},
            '自动扫描子网：' + ((lanInfo.subnets?.auto||[]).map(s =>
              s.cidr + (s.interface ? '（'+s.interface+'）' : '') + (s.truncated ? '（按 /24 截取）' : '')).join('、') || '未识别')),
          h('div',{className:'dsh-vault-row'},
            h('input',{className:'dsh-vault-input',style:{flex:1,minWidth:220},value:lanSubnetInput,
              placeholder:'额外私有子网，如 10.0.111.0/24',
              onChange:e=>setLanSubnetInput(e.target.value)}),
            h('button',{className:'dsh-vault-btn',disabled:saving||!lanSubnetInput.trim(),
              onClick:()=>mutate('/api/console/lan/subnets/add',{cidr:lanSubnetInput.trim()},d=>{
                setLan(d); setLanSubnetInput('');
              },'已添加发现子网并开始扫描')},'添加子网')),
          (lanInfo.subnets?.custom||[]).length > 0 && h('div',{className:'dsh-vault-list'},
            lanInfo.subnets.custom.map(cidr => h('div',{key:cidr,className:'dsh-vault-item'},
              h('span',{className:'dsh-vault-mono'},cidr),
              h('button',{className:'dsh-vault-btn',disabled:saving,
                onClick:()=>mutate('/api/console/lan/subnets/remove',{cidr},d=>setLan(d),'已移除发现子网')},'移除')))),
          incomingPairs.length > 0 && h('div',{className:'dsh-vault-alert dsh-vault-alert-warn'},
            h('strong',null,'待确认的互联请求'),
            incomingPairs.map(item => h('div',{key:item.requestId,className:'dsh-vault-item'},
              h('div',null,
                h('strong',null,item.fromName),
                h('div',{className:'dsh-vault-sub'},`${item.address}:${item.port} · 设备 ${item.fromId}`)),
              h('div',{className:'dsh-vault-row'},
                h('button',{className:'dsh-vault-btn dsh-vault-btn-primary',disabled:saving,
                  onClick:()=>mutate('/api/console/lan/pair/approve',{requestId:item.requestId},d=>setLan(d),'已允许互联，等待对方完成配对')},'允许互联'),
                h('button',{className:'dsh-vault-btn',disabled:saving,
                  onClick:()=>mutate('/api/console/lan/pair/reject',{requestId:item.requestId},d=>setLan(d),'已拒绝互联请求')},'拒绝'))))),
          discovered.length > 0
            ? h('div',{className:'dsh-vault-list'},discovered.map(d => {
                const already = peers.some(p => p.id === d.id);
                const outgoing = (lanInfo.outgoingPairs||[]).filter(o => o.targetId === d.id).at(-1);
                const waiting = outgoing && ['requesting','pending','approved'].includes(outgoing.status);
                return h('div',{key:d.id,className:'dsh-vault-item'},
                  h('div',null,
                    h('strong',null,d.name),
                    h('div',{className:'dsh-vault-sub'},`${d.host}:${d.port} · 最近发现 ${new Date(d.lastSeen).toLocaleTimeString()}${outgoing?.error ? ' · '+outgoing.error : ''}`)),
                  already
                    ? h('span',{className:'dsh-vault-badge dsh-vault-badge-ok'},'已互联')
                    : waiting
                      ? h('span',{className:'dsh-vault-badge'},pairStatus[outgoing.status] || outgoing.status)
                      : h('button',{className:'dsh-vault-btn dsh-vault-btn-primary',disabled:saving,
                          onClick:()=>mutate('/api/console/lan/pair/request',{deviceId:d.id},x=>setLan(x),'互联请求已发送，请在对方设备页确认')},
                          outgoing?.status === 'error' ? '重试互联' : '一键互联'));
              }))
            : h('div',{className:'dsh-vault-sub'},'尚未发现其他设备。确认对方已运行 DSH Console 并在同一网段，然后点击「扫描局域网」；EasyTier 等组网也可以在上方添加子网后扫描。'),
        );

        const configOfferCard = configOffers.length > 0 && h('div',{className:'dsh-vault-card'},
          h('h3',{className:'dsh-vault-card-title'},'收到的配置同步'),
          h('div',{className:'dsh-vault-sub'},'对方发送的配置不会自动生效。请核对预览，确认后才会写入本机并自动创建回滚点。'),
          configOffers.map(item => {
            const endpoints = item.summary?.endpointChanges || [];
            const allowThis = Boolean(lanAllowEndpoint[item.requestId]);
            return h('div',{key:item.requestId,className:'dsh-vault-item',style:{alignItems:'stretch'}},
              h('div',null,
                h('strong',null,item.fromName),
                h('div',{className:'dsh-vault-sub'},
                  `${configStatus[item.status] || item.status} · 模型提供商 ${item.summary?.modelProviderCount || 0} · 配置 ${item.summary?.rowCount || 0} 行`),
                item.error && h('div',{className:'dsh-vault-alert dsh-vault-alert-err'},item.error),
                textList('查看配置变更', item.summary?.changes),
                textList('查看提醒', item.summary?.warnings),
                textList('API 端点变更（需要确认）', endpoints),
                item.result?.rollbackId && h('div',{className:'dsh-vault-sub'},'本机回滚点：'+item.result.rollbackId),
                item.result?.restartRequired?.length > 0 && h('div',{className:'dsh-vault-alert dsh-vault-alert-warn',role:'status'},
                  h('strong',null,'需要重启 DSH 后生效'),
                  h('ul',{className:'dsh-vault-ul'},item.result.restartRequired.map((text,i)=>h('li',{key:i},text)))),
                item.result?.reauthNeeded?.length > 0 && h('div',{className:'dsh-vault-alert dsh-vault-alert-warn',role:'status'},
                  h('strong',null,'需要重新授权'),
                  h('ul',{className:'dsh-vault-ul'},item.result.reauthNeeded.map((r,i)=>h('li',{key:i},r.key||String(r))))),
                textList('应用后的提醒', item.result?.warnings)),
              item.status === 'pending' && h('div',null,
                endpoints.length > 0 && h('label',{className:'dsh-vault-check'},
                  h('input',{type:'checkbox',checked:allowThis,
                    onChange:e=>setLanAllowEndpoint(prev=>({...prev,[item.requestId]:e.target.checked}))}),
                  '我已核对并确认上述 API 端点变更安全'),
                h('div',{className:'dsh-vault-row'},
                  h('button',{className:'dsh-vault-btn dsh-vault-btn-primary',disabled:saving||(endpoints.length>0&&!allowThis),
                    onClick:()=>mutate('/api/console/lan/config/apply',{requestId:item.requestId,allowEndpointChange:allowThis},d=>{
                      setLan(d);
                      setLanAllowEndpoint(prev=>{const next={...prev};delete next[item.requestId];return next;});
                    },d=>{
                      const applied=(d.configOffers||[]).find(x=>x.requestId===item.requestId);
                      const needs=(applied?.result?.restartRequired?.length||0)+(applied?.result?.reauthNeeded?.length||0);
                      return needs ? '配置已应用，但有项目需要重启或重新授权，请查看下方提示' : '配置已应用，本机自动回滚点已创建';
                    })},'应用配置'),
                  h('button',{className:'dsh-vault-btn',disabled:saving,
                    onClick:()=>mutate('/api/console/lan/config/reject',{requestId:item.requestId},d=>setLan(d),'已拒绝配置同步')},'拒绝'))));
          }),
        );

        return h('div',{style:{display:'grid',gap:12}},
          lanCard,
          configOfferCard,
          h('div',{className:'dsh-vault-card'},
            h('h3',{className:'dsh-vault-card-title'},'本设备'),
            h('div',{className:'dsh-vault-mono'},stats?.device?.name||'本机'),
            h('div',{className:'dsh-vault-sub'},stats?.device?.id||''),
            h('button',{className:'dsh-vault-btn',disabled:saving,
              onClick:()=>mutate('/api/console/device/identity',{},setIdentity)},'显示设备同步凭据'),
            identity && h('div',{className:'dsh-vault-alert dsh-vault-alert-warn'},
              '远程设备 ID：'+identity.id+'\n同步令牌：'+identity.token+'\n请仅通过可信渠道传输，勿公开分享。')),
          h('div',{className:'dsh-vault-card'},
            h('div',{className:'dsh-vault-row',style:{justifyContent:'space-between'}},
              h('h3',{className:'dsh-vault-card-title'},'远程 DSH 设备'),
              h('button',{className:'dsh-vault-btn',disabled:saving,onClick:()=>mutate('/api/console/peers/sync',{}, d=>setPeers(d.peers||[]))},'立即同步')),
            h('div',{className:'dsh-vault-sub'},'需要目标设备也安装 DSH Console，并填写目标设备的 ID 和同步令牌。仅拉取统计元数据，不读取会话正文。'),
            peers.length ? peers.map(p=>{
              const latestConfig = (lanInfo.outgoingConfigs||[]).filter(c=>c.targetId===p.id).at(-1);
              return h('div',{className:'dsh-vault-item',key:p.id},
                h('div',null,h('strong',null,p.name),
                  h('div',{className:'dsh-vault-sub'},p.url+' · '+(p.last_sync?new Date(p.last_sync).toLocaleString():'尚未同步')+(p.lan?' · 局域网':'')),
                  p.last_error && h('div',{className:'dsh-vault-alert dsh-vault-alert-err'},p.last_error),
                  latestConfig && h('div',{className:'dsh-vault-sub'},'配置同步：'+(outgoingConfigStatus[latestConfig.status]||latestConfig.status)+(latestConfig.error?' · '+latestConfig.error:''))),
                h('div',{className:'dsh-vault-row'},
                  p.lan && h('button',{className:'dsh-vault-btn',disabled:saving,
                    onClick:()=>{if(window.confirm(`将通过局域网 HTTP（非 TLS）把本机配置和可迁移 API Key 发送给 ${p.name}。请确认对方是可信设备；对方确认前不会生效，继续？`))mutate('/api/console/lan/config/push',{peerId:p.id},d=>setLan(d),'配置同步请求已发送，等待对方预览并确认')}},'一键同步配置'),
                  h('button',{className:'dsh-vault-btn dsh-vault-btn-danger',disabled:saving,
                    onClick:()=>{
                      const message = p.lan
                        ? '移除该设备并撤销它的局域网访问授权？已同步的历史数据会保留。'
                        : '移除该设备同步配置？已同步的历史数据会保留。手动配置的设备共用本机同步令牌，移除不会轮换该令牌。';
                      if(window.confirm(message))mutate('/api/console/peers/delete',{id:p.id},d=>{setPeers(d.peers||[]);},p.lan?'已移除设备并撤销局域网授权':'已移除远程设备');
                    }},'移除')));
            })
              : h('div',{className:'dsh-vault-sub'},'尚未配置远程设备'),
            h('div',{className:'dsh-vault-grid'},field('远程设备 ID','id'),field('设备名称','name'),
              field('DSH 地址','url',{placeholder:'https://dsh.example.com'}),field('同步令牌','token'),
              field('远程 DSH Bearer Token（如启用远程访问认证）','accessToken')),
            h('button',{className:'dsh-vault-btn dsh-vault-btn-primary',disabled:saving,
              onClick:()=>mutate('/api/console/peers/save',peer,d=>setPeers(d.peers||[]))},'添加 / 更新设备')),
        );
      }

      function changeScope(update) {
        latest.current++;
        hasOverviewRef.current = false;
        setStats(previous => previous && {devices:previous.devices});
        setLogPage(0);
        setLogs([]);
        setLogTotal(0);
        setError('');
        update();
      }

      return h('div',{className:'dsh-vault'},
        h('h2',{className:'dsh-vault-title'},h('svg', { className: 'dv-logo', viewBox: '0 0 24 24', width: 20, height: 20, fill: 'none', stroke: 'currentColor', strokeWidth: 1.8, strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': true }, h('path', { d: 'M4 19V9m5 10V4m6 15v-7m5 7V7' })),'DSH Console'),
        h('div',{className:'dsh-vault-nav',role:'group','aria-label':'DSH Console'},
          [['overview','概览'],['logs','请求'],['pricing','定价'],['devices','设备'],['backup','备份']].map(([key,label])=>
            h('button',{key,'aria-pressed':tab===key,disabled:saving || vaultBusy,onClick:()=>{
              if (key === tab) return;
              if (tab === 'backup' && vaultDirty && !window.confirm(text('放弃尚未保存的 WebDAV 修改？', 'Discard unsaved WebDAV changes?'))) return;
              setError(''); setMessage(''); setTab(key);
            }},consoleIcon(key,'dv-nav-icon'),label))),
        showFilters && h('div',{className:'dv-filters'},
          h('select',{className:'dsh-vault-input','aria-label':'设备',value:filter,onChange:e=>changeScope(()=>setFilter(e.target.value))},
            h('option',{value:'local'},'本设备'),
            h('option',{value:'all'},'所有设备'),
            h('option',{value:'custom'},'自选设备')),
          h('select',{className:'dsh-vault-input','aria-label':'时间范围',value:period,onChange:e=>changeScope(()=>setPeriod(e.target.value))},
            [['15m','15 分钟'],['1h','1 小时'],['6h','6 小时'],['1d','24 小时'],['7d','7 天'],['30d','30 天'],['all','全部']].map(([v,l])=>h('option',{value:v,key:v},l))),
          h('button',{className:'dsh-vault-btn',onClick:()=>load(true),disabled:refreshing},refreshing?'刷新中':'刷新')),
        filter==='custom' && showFilters && h('div',{className:'dsh-vault-row'},
          devices.map(d=>h('label',{className:'dsh-vault-check',key:d.id},
            h('input',{type:'checkbox',checked:selected.includes(d.id),onChange:e=>changeScope(()=>setSelected(e.target.checked?[...selected,d.id]:selected.filter(x=>x!==d.id)))}),d.name))),
        error && h('div',{className:'dsh-vault-alert dsh-vault-alert-err',role:'alert'},error),
        message && h('div',{className:'dsh-vault-alert dsh-vault-alert-ok'},message),
        emptySelection && note('请选择至少一台设备。'),
        !emptySelection && tab==='overview' && renderOverview(),
        !emptySelection && tab==='logs' && renderLogs(),
        tab==='pricing' && renderPricing(),
        tab==='devices' && renderDevices(),
        tab==='backup' && h(VaultSection, { text, loading: vaultBusy, setLoading: setVaultBusy, onDirtyChange: setVaultDirty }),
      );
    }

    function apply(ctx) {
      ctx.effect(() => ensureStyles(), 'dsh-vault: styles');
      ctx.effect(() => ctx.slots.inject('settings.section', () => ctx.slots.register({
        name: 'settings.section',
        id: 'vault',
        order: 90,
        label: () => 'DSH Console',
      }, () => h(ConsoleSection, { locale: ctx.get('locale') }))), 'dsh-console: settings section');
    }

    exports.apply = apply;
    exports.inject = inject;
    return module.exports;
  },
});
