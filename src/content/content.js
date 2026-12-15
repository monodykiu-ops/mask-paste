/**
 * MaskPaste Content Script v1.1.0
 * - Capture-phase paste interception with isolated Closed Shadow-DOM confirmation modal
 * - Live Masking Mode switcher (Reversible {{TOKEN}} / Partial sk-p••••56 / Strict [REDACTED])
 * - Inline Before/After Diff View toggle & per-value Ignore option
 * - Webpage "Copy code" button listener & Alt+Shift+R instant clipboard placeholder restore
 */
(function () {
  'use strict';

  const Core = globalThis.MaskPasteCore;
  if (!Core) return;

  const NON_TEXT_INPUT_TYPES = new Set([
    'button',
    'checkbox',
    'color',
    'date',
    'datetime-local',
    'file',
    'hidden',
    'image',
    'month',
    'radio',
    'range',
    'reset',
    'submit',
    'time',
    'week'
  ]);

  const bypassedEvents = new WeakSet();

  let cachedSettings = {
    enabled: true,
    maskMode: 'placeholder',
    autoRestoreOnCopy: false,
    categories: Object.assign({}, Core.DEFAULT_CATEGORIES),
    whitelistedDomains: [],
    ignoredValues: [],
    customRules: []
  };

  let cachedVault = Core.createVault();
  let activeHost = null;
  let activeKeyHandler = null;
  let toastHost = null;
  let toastTimer = null;

  function sendBgMessage(payload) {
    return new Promise(function (resolve) {
      try {
        if (!chrome || !chrome.runtime || !chrome.runtime.id) {
          resolve(null);
          return;
        }
        chrome.runtime.sendMessage(payload, function (resp) {
          if (chrome.runtime.lastError) {
            resolve(null);
            return;
          }
          resolve(resp || null);
        });
      } catch (_err) {
        resolve(null);
      }
    });
  }

  async function syncState() {
    const resp = await sendBgMessage({ type: 'GET_STATE' });
    if (resp && resp.ok) {
      if (resp.settings) cachedSettings = Object.assign({}, cachedSettings, resp.settings);
      if (resp.vault) cachedVault = Core.createVault(resp.vault);
    }
  }

  syncState();

  try {
    if (chrome && chrome.storage && chrome.storage.onChanged) {
      chrome.storage.onChanged.addListener(function (changes, area) {
        if (area === 'local' && changes.settings && changes.settings.newValue) {
          cachedSettings = Object.assign({}, cachedSettings, changes.settings.newValue);
        }
      });
    }
  } catch (_err) {
    // Ignore invalidated extension context
  }

  function isDomainWhitelisted(hostname) {
    if (!hostname) return false;
    const host = hostname.toLowerCase();
    const list = cachedSettings.whitelistedDomains || [];
    for (let i = 0; i < list.length; i++) {
      const item = String(list[i] || '').toLowerCase();
      if (!item) continue;
      if (host === item || host.endsWith('.' + item)) {
        return true;
      }
    }
    return false;
  }

  function resolveEditableTarget(event) {
    const path = event.composedPath ? event.composedPath() : [];
    const candidates = [];
    if (path.length > 0) candidates.push(path[0]);
    if (event.target) candidates.push(event.target);
    if (document.activeElement) candidates.push(document.activeElement);

    for (let i = 0; i < candidates.length; i++) {
      let el = candidates[i];
      while (el && el.nodeType === 1) {
        const tag = (el.tagName || '').toLowerCase();
        if (tag === 'textarea' && !el.readOnly && !el.disabled) return el;
        if (tag === 'input' && !el.readOnly && !el.disabled) {
          const type = (el.type || 'text').toLowerCase();
          if (!NON_TEXT_INPUT_TYPES.has(type)) return el;
        }
        if (el.isContentEditable) return el;
        el = el.parentElement;
      }
    }
    return null;
  }

  function captureInsertionState(el) {
    const tag = (el.tagName || '').toLowerCase();
    if (tag === 'textarea' || tag === 'input') {
      let start = null;
      let end = null;
      try {
        start = typeof el.selectionStart === 'number' ? el.selectionStart : el.value.length;
        end = typeof el.selectionEnd === 'number' ? el.selectionEnd : el.value.length;
      } catch (_err) {
        start = (el.value || '').length;
        end = start;
      }
      return { kind: 'input', el: el, start: start, end: end };
    }

    let savedRange = null;
    const sel = window.getSelection ? window.getSelection() : null;
    if (sel && sel.rangeCount > 0) {
      try {
        savedRange = sel.getRangeAt(0).cloneRange();
      } catch (_err) {
        savedRange = null;
      }
    }
    return { kind: 'contenteditable', el: el, range: savedRange };
  }

  function insertTextIntoTarget(targetState, text) {
    if (!targetState || !targetState.el) return;
    const el = targetState.el;

    if (targetState.kind === 'input') {
      el.focus();
      try {
        if (typeof targetState.start === 'number' && el.setSelectionRange) {
          el.setSelectionRange(targetState.start, targetState.end);
        }
      } catch (_err) {
        // Ignore selection errors
      }

      const beforeVal = el.value;
      let inserted = false;
      try {
        inserted = document.execCommand('insertText', false, text);
      } catch (_err) {
        inserted = false;
      }

      if (!inserted || el.value === beforeVal) {
        const start = typeof targetState.start === 'number' ? targetState.start : beforeVal.length;
        const end = typeof targetState.end === 'number' ? targetState.end : beforeVal.length;
        const nextVal = beforeVal.slice(0, start) + text + beforeVal.slice(end);

        const proto =
          el.tagName.toLowerCase() === 'textarea'
            ? window.HTMLTextAreaElement.prototype
            : window.HTMLInputElement.prototype;
        const nativeSetter = Object.getOwnPropertyDescriptor(proto, 'value');
        if (nativeSetter && nativeSetter.set) {
          nativeSetter.set.call(el, nextVal);
        } else {
          el.value = nextVal;
        }

        const caret = start + text.length;
        try {
          if (el.setSelectionRange) el.setSelectionRange(caret, caret);
        } catch (_err) {
          // Ignore
        }

        el.dispatchEvent(
          new InputEvent('input', {
            bubbles: true,
            inputType: 'insertFromPaste',
            data: text
          })
        );
        el.dispatchEvent(new Event('change', { bubbles: true }));
      }
      return;
    }

    el.focus();
    const sel = window.getSelection ? window.getSelection() : null;
    if (sel && targetState.range) {
      try {
        sel.removeAllRanges();
        sel.addRange(targetState.range);
      } catch (_err) {
        // Ignore
      }
    }

    let handledByEditor = false;
    try {
      const dt = new DataTransfer();
      dt.setData('text/plain', text);
      const syntheticPaste = new ClipboardEvent('paste', {
        bubbles: true,
        cancelable: true,
        clipboardData: dt
      });
      bypassedEvents.add(syntheticPaste);
      const notCancelled = el.dispatchEvent(syntheticPaste);
      if (!notCancelled || syntheticPaste.defaultPrevented) {
        handledByEditor = true;
      }
    } catch (_err) {
      handledByEditor = false;
    }

    if (handledByEditor) return;

    let execOk = false;
    try {
      execOk = document.execCommand('insertText', false, text);
    } catch (_err) {
      execOk = false;
    }

    if (!execOk && sel && sel.rangeCount > 0) {
      const range = sel.getRangeAt(0);
      range.deleteContents();
      const textNode = document.createTextNode(text);
      range.insertNode(textNode);
      range.setStartAfter(textNode);
      range.collapse(true);
      sel.removeAllRanges();
      sel.addRange(range);
      el.dispatchEvent(
        new InputEvent('input', {
          bubbles: true,
          inputType: 'insertFromPaste',
          data: text
        })
      );
    }
  }

  function closeModal() {
    if (activeKeyHandler) {
      window.removeEventListener('keydown', activeKeyHandler, true);
      activeKeyHandler = null;
    }
    if (activeHost && activeHost.parentNode) {
      activeHost.parentNode.removeChild(activeHost);
    }
    activeHost = null;
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function formatCleanPreview(redaction) {
    const maskedText = redaction.maskedText;
    const truncated =
      maskedText.length > 1500 ? maskedText.slice(0, 1500) + '\n… (预览已截断)' : maskedText;
    const escaped = escapeHtml(truncated);
    return escaped
      .replace(/\{\{[A-Z0-9_]+_\d+\}\}/g, '<span class="mp-token-pill">$&</span>')
      .replace(/\[REDACTED:[A-Z0-9_]+\]/g, '<span class="mp-token-pill">$&</span>');
  }

  function formatDiffPreview(redaction) {
    const segs = redaction.diffSegments || [];
    let html = '';
    let charCount = 0;
    for (let i = 0; i < segs.length; i++) {
      const seg = segs[i];
      if (charCount > 1500) {
        html += '\n… (对比预览已截断)';
        break;
      }
      if (seg.type === 'text') {
        html += escapeHtml(seg.value);
        charCount += seg.value.length;
      } else if (seg.type === 'secret') {
        if (seg.selected) {
          html +=
            '<span class="mp-diff-del" title="' +
            escapeHtml(seg.label) +
            '">' +
            escapeHtml(seg.previewRaw) +
            '</span><span class="mp-token-pill">' +
            escapeHtml(seg.replacement) +
            '</span>';
        } else {
          html += '<span class="mp-diff-keep">' + escapeHtml(seg.raw) + '</span>';
        }
        charCount += seg.raw.length;
      }
    }
    return html;
  }

  async function openGuardModal(rawText, initialMatches, targetState) {
    closeModal();

    const bgVaultResp = await sendBgMessage({ type: 'GET_VAULT' });
    if (bgVaultResp && bgVaultResp.ok && bgVaultResp.vault) {
      cachedVault = Core.createVault(bgVaultResp.vault);
    }

    sendBgMessage({ type: 'RECORD_STATS', interceptedPastes: 1 });

    let currentMatches = initialMatches.slice();
    const selectedIndices = new Set(
      currentMatches.map(function (_m, idx) {
        return idx;
      })
    );
    let currentMaskMode = cachedSettings.maskMode || 'placeholder';
    let showDiffView = false;

    const host = document.createElement('div');
    host.setAttribute('data-maskpaste-guard', 'true');
    host.style.cssText = 'all: initial; position: fixed; z-index: 2147483647; inset: 0;';
    const shadow = host.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent = `
      :host { all: initial; }
      * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif; }
      .mp-backdrop {
        position: fixed;
        inset: 0;
        background: rgba(15, 23, 42, 0.58);
        backdrop-filter: blur(4px);
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 16px;
        animation: mpFadeIn 0.14s ease-out;
      }
      @keyframes mpFadeIn {
        from { opacity: 0; transform: scale(0.98); }
        to { opacity: 1; transform: scale(1); }
      }
      .mp-card {
        width: 100%;
        max-width: 590px;
        background: #0f172a;
        color: #f8fafc;
        border: 1px solid rgba(148, 163, 184, 0.25);
        border-radius: 14px;
        box-shadow: 0 24px 48px -12px rgba(0, 0, 0, 0.65);
        overflow: hidden;
        display: flex;
        flex-direction: column;
        max-height: 88vh;
      }
      .mp-header {
        padding: 15px 18px 12px;
        border-bottom: 1px solid rgba(148, 163, 184, 0.14);
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
      }
      .mp-title-wrap {
        display: flex;
        align-items: center;
        gap: 10px;
      }
      .mp-shield {
        width: 32px;
        height: 32px;
        border-radius: 8px;
        background: linear-gradient(135deg, #10b981, #059669);
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 17px;
        flex-shrink: 0;
      }
      .mp-title { font-size: 15px; font-weight: 600; color: #f8fafc; margin: 0; }
      .mp-subtitle { font-size: 12px; color: #94a3b8; margin: 2px 0 0; }
      .mp-close {
        background: transparent;
        border: none;
        color: #94a3b8;
        cursor: pointer;
        font-size: 18px;
        padding: 4px 8px;
        border-radius: 6px;
      }
      .mp-close:hover { background: rgba(148, 163, 184, 0.15); color: #f8fafc; }
      .mp-body {
        padding: 13px 18px;
        overflow-y: auto;
        display: flex;
        flex-direction: column;
        gap: 11px;
      }
      .mp-mode-bar {
        display: flex;
        gap: 6px;
        background: rgba(2, 6, 23, 0.55);
        padding: 4px;
        border-radius: 9px;
        border: 1px solid rgba(148, 163, 184, 0.14);
      }
      .mp-mode-btn {
        flex: 1;
        background: transparent;
        border: none;
        color: #94a3b8;
        padding: 6px 8px;
        border-radius: 6px;
        font-size: 11.5px;
        font-weight: 600;
        cursor: pointer;
        transition: all 0.12s;
      }
      .mp-mode-btn:hover { color: #e2e8f0; }
      .mp-mode-btn.active {
        background: rgba(16, 185, 129, 0.18);
        color: #34d399;
        border: 1px solid rgba(16, 185, 129, 0.35);
      }
      .mp-section-label {
        font-size: 11px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        color: #94a3b8;
        display: flex;
        justify-content: space-between;
        align-items: center;
      }
      .mp-view-switch {
        background: rgba(30, 41, 59, 0.9);
        border: 1px solid rgba(148, 163, 184, 0.24);
        color: #cbd5e1;
        border-radius: 5px;
        padding: 2px 8px;
        font-size: 11px;
        cursor: pointer;
      }
      .mp-view-switch:hover { border-color: #10b981; color: #34d399; }
      .mp-items {
        display: flex;
        flex-direction: column;
        gap: 6px;
        max-height: 155px;
        overflow-y: auto;
        padding-right: 2px;
      }
      .mp-item {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        padding: 6px 10px;
        border-radius: 8px;
        background: rgba(30, 41, 59, 0.8);
        border: 1px solid rgba(148, 163, 184, 0.14);
        font-size: 12.5px;
      }
      .mp-item:hover { border-color: rgba(16, 185, 129, 0.45); }
      .mp-item-left {
        display: flex;
        align-items: center;
        gap: 8px;
        min-width: 0;
        cursor: pointer;
        flex: 1;
      }
      .mp-item input[type="checkbox"] {
        accent-color: #10b981;
        width: 15px;
        height: 15px;
        cursor: pointer;
        margin: 0;
      }
      .mp-badge {
        font-size: 11px;
        font-weight: 600;
        padding: 2px 6px;
        border-radius: 4px;
        background: rgba(16, 185, 129, 0.16);
        color: #34d399;
        white-space: nowrap;
      }
      .mp-raw-snippet {
        color: #cbd5e1;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 12px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .mp-item-right {
        display: flex;
        align-items: center;
        gap: 8px;
        flex-shrink: 0;
      }
      .mp-arrow-token {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 11.5px;
        color: #fbbf24;
        white-space: nowrap;
      }
      .mp-ignore-val {
        background: transparent;
        border: 1px solid rgba(148, 163, 184, 0.22);
        color: #94a3b8;
        border-radius: 4px;
        padding: 1px 6px;
        font-size: 10.5px;
        cursor: pointer;
      }
      .mp-ignore-val:hover { color: #f87171; border-color: rgba(248, 113, 113, 0.45); }
      .mp-preview {
        background: #020617;
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 8px;
        padding: 10px 12px;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 12px;
        line-height: 1.58;
        color: #e2e8f0;
        white-space: pre-wrap;
        word-break: break-all;
        max-height: 165px;
        overflow-y: auto;
      }
      .mp-token-pill {
        background: rgba(16, 185, 129, 0.2);
        color: #34d399;
        border: 1px solid rgba(16, 185, 129, 0.4);
        border-radius: 4px;
        padding: 0 4px;
        font-weight: 600;
      }
      .mp-diff-del {
        background: rgba(239, 68, 68, 0.18);
        color: #fca5a5;
        text-decoration: line-through;
        border-radius: 4px;
        padding: 0 4px;
        margin-right: 3px;
      }
      .mp-diff-keep {
        background: rgba(245, 158, 11, 0.16);
        color: #fcd34d;
        border-radius: 4px;
        padding: 0 4px;
      }
      .mp-footer {
        padding: 12px 18px;
        background: rgba(15, 23, 42, 0.95);
        border-top: 1px solid rgba(148, 163, 184, 0.14);
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
        flex-wrap: wrap;
      }
      .mp-whitelist-btn {
        background: transparent;
        border: none;
        color: #94a3b8;
        font-size: 12px;
        cursor: pointer;
        padding: 6px 4px;
        text-decoration: underline;
        text-underline-offset: 3px;
      }
      .mp-whitelist-btn:hover { color: #e2e8f0; }
      .mp-actions {
        display: flex;
        align-items: center;
        gap: 8px;
        margin-left: auto;
      }
      .mp-btn {
        border-radius: 8px;
        padding: 8px 13px;
        font-size: 12.5px;
        font-weight: 600;
        cursor: pointer;
        border: 1px solid transparent;
        display: inline-flex;
        align-items: center;
        gap: 6px;
      }
      .mp-btn-raw {
        background: rgba(51, 65, 85, 0.7);
        color: #cbd5e1;
        border-color: rgba(148, 163, 184, 0.22);
      }
      .mp-btn-raw:hover { background: rgba(71, 85, 105, 0.9); color: #fff; }
      .mp-btn-mask {
        background: linear-gradient(135deg, #10b981, #059669);
        color: #022c22;
      }
      .mp-btn-mask:hover { filter: brightness(1.08); }
      .mp-kbd {
        font-size: 10.5px;
        padding: 1px 5px;
        border-radius: 4px;
        background: rgba(0, 0, 0, 0.22);
        font-weight: 500;
      }
    `;

    const wrapper = document.createElement('div');
    wrapper.className = 'mp-backdrop';
    const currentDomain = location.hostname || '当前页面';

    wrapper.innerHTML = `
      <div class="mp-card" role="dialog" aria-modal="true">
        <div class="mp-header">
          <div class="mp-title-wrap">
            <div class="mp-shield">🛡️</div>
            <div>
              <h3 class="mp-title" id="mp-heading-count">检测到 ${currentMatches.length} 处敏感内容</h3>
              <p class="mp-subtitle">已暂停粘贴至 <strong>${escapeHtml(currentDomain)}</strong> · 本地零联网处理</p>
            </div>
          </div>
          <button class="mp-close" data-action="cancel" title="取消 (Esc)">✕</button>
        </div>
        <div class="mp-body">
          <div class="mp-mode-bar" id="mp-mode-bar">
            <button class="mp-mode-btn" data-mode="placeholder">🔄 可逆占位符 {{KEY_1}}</button>
            <button class="mp-mode-btn" data-mode="partial">👁️ 首尾保留 sk-p••••56</button>
            <button class="mp-mode-btn" data-mode="redacted">🔒 严格抹除 [REDACTED]</button>
          </div>
          <div class="mp-section-label">
            <span>检测项（可勾选或永久忽略某项）</span>
            <span id="mp-selected-count"></span>
          </div>
          <div class="mp-items" id="mp-items-list"></div>
          <div class="mp-section-label">
            <span id="mp-preview-title">脱敏后结果预览</span>
            <button class="mp-view-switch" id="mp-toggle-diff">切换：前后对比 Diff</button>
          </div>
          <div class="mp-preview" id="mp-preview-box"></div>
        </div>
        <div class="mp-footer">
          <button class="mp-whitelist-btn" data-action="whitelist">
            信任 ${escapeHtml(currentDomain)} 并原样粘贴
          </button>
          <div class="mp-actions">
            <button class="mp-btn mp-btn-raw" data-action="raw">
              原样粘贴 <span class="mp-kbd">Shift+Enter</span>
            </button>
            <button class="mp-btn mp-btn-mask" data-action="mask" id="mp-primary-btn">
              脱敏并粘贴 <span class="mp-kbd">Enter</span>
            </button>
          </div>
        </div>
      </div>
    `;

    shadow.appendChild(style);
    shadow.appendChild(wrapper);

    const headingCountEl = shadow.getElementById('mp-heading-count');
    const itemsListEl = shadow.getElementById('mp-items-list');
    const previewBoxEl = shadow.getElementById('mp-preview-box');
    const previewTitleEl = shadow.getElementById('mp-preview-title');
    const toggleDiffBtn = shadow.getElementById('mp-toggle-diff');
    const selectedCountEl = shadow.getElementById('mp-selected-count');
    const primaryBtn = shadow.getElementById('mp-primary-btn');

    let latestRedaction = null;

    function refreshView() {
      shadow.querySelectorAll('.mp-mode-btn').forEach(function (btn) {
        btn.classList.toggle('active', btn.getAttribute('data-mode') === currentMaskMode);
      });

      latestRedaction = Core.redact(rawText, {
        maskMode: currentMaskMode,
        matches: currentMatches,
        selectedIndices: selectedIndices,
        vault: cachedVault
      });

      headingCountEl.textContent = '检测到 ' + currentMatches.length + ' 处敏感内容';
      selectedCountEl.textContent =
        '已选 ' + latestRedaction.appliedCount + ' / ' + currentMatches.length + ' 项';

      if (showDiffView) {
        previewTitleEl.textContent = '前后对比视图（红线删除原值 → 绿底替换值）';
        toggleDiffBtn.textContent = '切换：纯结果预览';
        previewBoxEl.innerHTML = formatDiffPreview(latestRedaction);
      } else {
        previewTitleEl.textContent =
          currentMaskMode === 'placeholder'
            ? '脱敏后预览（AI 回复后支持 Alt+Shift+R 一键还原）'
            : '脱敏后预览（不可逆打码，适合公开 Issue / 群聊分享）';
        toggleDiffBtn.textContent = '切换：前后对比 Diff';
        previewBoxEl.innerHTML = formatCleanPreview(latestRedaction);
      }

      itemsListEl.innerHTML = '';
      latestRedaction.matches.forEach(function (m, idx) {
        const row = document.createElement('div');
        row.className = 'mp-item';
        row.innerHTML = `
          <label class="mp-item-left">
            <input type="checkbox" data-idx="${idx}" ${m.selected ? 'checked' : ''} />
            <span class="mp-badge">${escapeHtml(m.label)}</span>
            <span class="mp-raw-snippet">${escapeHtml(m.previewValue)}</span>
          </label>
          <span class="mp-item-right">
            <span class="mp-arrow-token">→ ${escapeHtml(m.replacement)}</span>
            <button class="mp-ignore-val" data-ignore-idx="${idx}" title="将此文本加入本地忽略名单，不再提醒">忽略</button>
          </span>
        `;
        const checkbox = row.querySelector('input');
        checkbox.addEventListener('change', function () {
          if (checkbox.checked) selectedIndices.add(idx);
          else selectedIndices.delete(idx);
          refreshView();
        });
        row.querySelector('[data-ignore-idx]').addEventListener('click', async function () {
          const valToIgnore = m.value;
          const resp = await sendBgMessage({ type: 'IGNORE_VALUE', value: valToIgnore });
          if (resp && resp.ok && resp.settings) {
            cachedSettings = Object.assign({}, cachedSettings, resp.settings);
          }
          currentMatches = Core.scan(rawText, cachedSettings);
          if (currentMatches.length === 0) {
            applyRawPaste();
            return;
          }
          selectedIndices.clear();
          currentMatches.forEach(function (_item, i) {
            selectedIndices.add(i);
          });
          refreshView();
        });
        itemsListEl.appendChild(row);
      });
    }

    shadow.querySelectorAll('.mp-mode-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        currentMaskMode = btn.getAttribute('data-mode') || 'placeholder';
        refreshView();
      });
    });

    toggleDiffBtn.addEventListener('click', function () {
      showDiffView = !showDiffView;
      refreshView();
    });

    async function applyMaskAndPaste() {
      if (!latestRedaction) refreshView();
      if (currentMaskMode === 'placeholder') {
        cachedVault = latestRedaction.vault;
        await sendBgMessage({ type: 'SAVE_VAULT', vault: cachedVault });
      }
      if (latestRedaction.appliedCount > 0) {
        sendBgMessage({ type: 'RECORD_STATS', maskedSecrets: latestRedaction.appliedCount });
      }
      const outText = latestRedaction.maskedText;
      closeModal();
      insertTextIntoTarget(targetState, outText);
    }

    function applyRawPaste() {
      closeModal();
      insertTextIntoTarget(targetState, rawText);
    }

    async function applyWhitelistAndPaste() {
      if (location.hostname) {
        const resp = await sendBgMessage({
          type: 'WHITELIST_DOMAIN',
          domain: location.hostname
        });
        if (resp && resp.ok && resp.settings) {
          cachedSettings = Object.assign({}, cachedSettings, resp.settings);
        }
      }
      applyRawPaste();
    }

    wrapper.addEventListener('click', function (ev) {
      if (ev.target === wrapper) {
        closeModal();
        return;
      }
      const btn = ev.target.closest ? ev.target.closest('[data-action]') : null;
      if (!btn) return;
      const action = btn.getAttribute('data-action');
      if (action === 'mask') applyMaskAndPaste();
      else if (action === 'raw') applyRawPaste();
      else if (action === 'whitelist') applyWhitelistAndPaste();
      else if (action === 'cancel') closeModal();
    });

    activeKeyHandler = function (ev) {
      if (!activeHost) return;
      if (ev.key === 'Escape') {
        ev.preventDefault();
        ev.stopPropagation();
        closeModal();
      } else if (ev.key === 'Enter' && ev.shiftKey) {
        ev.preventDefault();
        ev.stopPropagation();
        applyRawPaste();
      } else if (ev.key === 'Enter' && !ev.shiftKey) {
        ev.preventDefault();
        ev.stopPropagation();
        applyMaskAndPaste();
      }
    };

    window.addEventListener('keydown', activeKeyHandler, true);
    refreshView();

    (document.documentElement || document.body).appendChild(host);
    activeHost = host;
    setTimeout(function () {
      try {
        primaryBtn.focus();
      } catch (_err) {
        // Ignore focus restriction
      }
    }, 10);
  }

  function showRestoreToast(message, actionLabel, onAction) {
    if (toastTimer) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    if (toastHost && toastHost.parentNode) {
      toastHost.parentNode.removeChild(toastHost);
    }

    const host = document.createElement('div');
    host.style.cssText = 'all: initial; position: fixed; right: 18px; bottom: 18px; z-index: 2147483646;';
    const shadow = host.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent = `
      .mp-toast {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
        background: #0f172a;
        color: #f8fafc;
        border: 1px solid rgba(16, 185, 129, 0.45);
        border-radius: 10px;
        padding: 10px 14px;
        box-shadow: 0 12px 28px rgba(0, 0, 0, 0.45);
        display: flex;
        align-items: center;
        gap: 10px;
        font-size: 12.5px;
      }
      .mp-toast-btn {
        background: #10b981;
        color: #022c22;
        border: none;
        border-radius: 6px;
        padding: 5px 10px;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
      }
      .mp-toast-btn:hover { filter: brightness(1.08); }
    `;

    const box = document.createElement('div');
    box.className = 'mp-toast';
    const span = document.createElement('span');
    span.textContent = message;
    box.appendChild(span);

    if (actionLabel && typeof onAction === 'function') {
      const btn = document.createElement('button');
      btn.className = 'mp-toast-btn';
      btn.textContent = actionLabel;
      btn.addEventListener('click', function () {
        onAction(btn, span);
      });
      box.appendChild(btn);
    }

    shadow.appendChild(style);
    shadow.appendChild(box);
    (document.documentElement || document.body).appendChild(host);
    toastHost = host;

    toastTimer = setTimeout(function () {
      if (toastHost && toastHost.parentNode) {
        toastHost.parentNode.removeChild(toastHost);
      }
      toastHost = null;
    }, 6800);
  }

  async function restoreCurrentClipboardInteractive(btn, span) {
    const bgVaultResp = await sendBgMessage({ type: 'GET_VAULT' });
    if (bgVaultResp && bgVaultResp.ok && bgVaultResp.vault) {
      cachedVault = Core.createVault(bgVaultResp.vault);
    }
    try {
      const clipText = await navigator.clipboard.readText();
      if (!clipText) {
        if (span) span.textContent = '剪贴板中暂无文本内容';
        if (btn) btn.remove();
        return;
      }
      const restored = Core.restore(clipText, cachedVault);
      if (restored.restoredCount === 0) {
        if (span) span.textContent = '剪贴板中未包含可还原的占位符';
        if (btn) btn.remove();
        return;
      }
      await navigator.clipboard.writeText(restored.restoredText);
      sendBgMessage({ type: 'RECORD_STATS', restoredSecrets: restored.restoredCount });
      if (span) span.textContent = '✅ 已无损还原 ' + restored.restoredCount + ' 处真实凭证到剪贴板！';
      if (btn) btn.remove();
    } catch (_err) {
      if (span) span.textContent = '⚠️ 请点击浏览器右上角 MaskPaste 图标一键还原';
      if (btn) btn.remove();
    }
  }

  // Capture-phase paste listener
  window.addEventListener(
    'paste',
    function (event) {
      if (bypassedEvents.has(event)) return;
      if (activeHost && event.target === activeHost) return;
      if (!cachedSettings.enabled) return;
      if (isDomainWhitelisted(location.hostname)) return;

      const editableEl = resolveEditableTarget(event);
      if (!editableEl) return;

      const rawText =
        event.clipboardData && typeof event.clipboardData.getData === 'function'
          ? event.clipboardData.getData('text/plain')
          : '';
      if (!rawText || rawText.length < 6) return;

      const matches = Core.scan(rawText, cachedSettings);
      if (!matches || matches.length === 0) return;

      event.preventDefault();
      event.stopImmediatePropagation();

      const targetState = captureInsertionState(editableEl);
      openGuardModal(rawText, matches, targetState);
    },
    true
  );

  // Copy event listener (Ctrl+C)
  window.addEventListener(
    'copy',
    function (event) {
      if (!cachedSettings.enabled) return;
      const sel = window.getSelection ? window.getSelection() : null;
      const selectedText = sel ? sel.toString() : '';
      if (!selectedText || selectedText.indexOf('{{') === -1) return;

      const foundTokens = Core.findRestorableTokens(selectedText, cachedVault);
      if (foundTokens.length === 0) return;

      const result = Core.restore(selectedText, cachedVault);
      if (result.restoredCount === 0) return;

      if (cachedSettings.autoRestoreOnCopy && event.clipboardData) {
        event.clipboardData.setData('text/plain', result.restoredText);
        event.preventDefault();
        sendBgMessage({ type: 'RECORD_STATS', restoredSecrets: result.restoredCount });
        showRestoreToast('✨ MaskPaste 已自动还原 ' + result.restoredCount + ' 处脱敏占位符');
      } else {
        showRestoreToast(
          '🔑 复制内容含 ' + foundTokens.length + ' 个脱敏占位符',
          '一键还原到剪贴板',
          async function (btn, span) {
            try {
              await navigator.clipboard.writeText(result.restoredText);
              sendBgMessage({ type: 'RECORD_STATS', restoredSecrets: result.restoredCount });
              span.textContent = '✅ 已还原 ' + result.restoredCount + ' 处真实值到剪贴板！';
              btn.remove();
            } catch (_err) {
              await restoreCurrentClipboardInteractive(btn, span);
            }
          }
        );
      }
    },
    true
  );

  // Detect clicks on AI chat "Copy code" buttons (ChatGPT, Claude, DeepSeek, GitHub, etc.)
  window.addEventListener(
    'click',
    function (event) {
      if (!cachedSettings.enabled) return;
      const vaultCount = Object.keys((cachedVault && cachedVault.tokenToValue) || {}).length;
      if (vaultCount === 0) return;

      const target = event.target;
      if (!target || !target.closest) return;
      const btn = target.closest('button, [role="button"]');
      if (!btn) return;

      const hint = (
        (btn.getAttribute('aria-label') || '') +
        ' ' +
        (btn.getAttribute('title') || '') +
        ' ' +
        (btn.getAttribute('data-testid') || '') +
        ' ' +
        (btn.textContent || '').slice(0, 32)
      ).toLowerCase();

      if (!/(?:\bcopy\b|复制)/.test(hint)) return;

      // Check nearby code/message text to only prompt when {{TOKEN_N}} is actually nearby!
      const container = btn.closest('pre, .code-block, article, [data-message-author-role]') || btn.parentElement;
      const nearbyText = container ? container.textContent || '' : '';
      if (nearbyText && Core.findRestorableTokens(nearbyText, cachedVault).length === 0) {
        return;
      }

      setTimeout(function () {
        showRestoreToast(
          '🔑 检测到代码块含脱敏占位符 (Alt+Shift+R)',
          '一键还原剪贴板',
          restoreCurrentClipboardInteractive
        );
      }, 120);
    },
    true
  );

  // Global keyboard shortcut Alt+Shift+R to prompt/restore clipboard placeholders
  window.addEventListener('keydown', function (ev) {
    if (!cachedSettings.enabled) return;
    if (ev.altKey && ev.shiftKey && (ev.key === 'R' || ev.key === 'r')) {
      ev.preventDefault();
      showRestoreToast(
        '🔑 MaskPaste 剪贴板占位符还原',
        '立即还原剪贴板',
        restoreCurrentClipboardInteractive
      );
    }
  });
})();
