/**
 * MaskPaste Extension Popup Controller v1.1.0
 */
(function () {
  'use strict';

  const Core = globalThis.MaskPasteCore;

  let settings = {
    enabled: true,
    maskMode: 'placeholder',
    autoRestoreOnCopy: false,
    categories: Object.assign({}, Core.DEFAULT_CATEGORIES),
    whitelistedDomains: [],
    ignoredValues: [],
    customRules: [],
    stats: { interceptedPastes: 0, maskedSecrets: 0, restoredSecrets: 0 }
  };

  let vault = Core.createVault();
  let activeHostname = '';
  let lastImportedFilename = 'sanitized.txt';
  let toastTimeout = null;

  const toggleEnabledEl = document.getElementById('toggle-enabled');
  const toggleAutoRestoreEl = document.getElementById('toggle-auto-restore');
  const vaultDotEl = document.getElementById('vault-dot');
  const vaultSummaryEl = document.getElementById('vault-summary');
  const btnRestoreClipboardEl = document.getElementById('btn-restore-clipboard');
  const toastEl = document.getElementById('status-toast');

  const currentDomainEl = document.getElementById('current-domain');
  const btnToggleDomainEl = document.getElementById('btn-toggle-domain');
  const categoryListEl = document.getElementById('category-list');

  const statPastesEl = document.getElementById('stat-pastes');
  const statMaskedEl = document.getElementById('stat-masked');
  const statRestoredEl = document.getElementById('stat-restored');

  const wbInputEl = document.getElementById('workbench-input');
  const fileScrubInputEl = document.getElementById('file-scrub-input');
  const btnWbDownloadEl = document.getElementById('btn-wb-download');
  const btnWbMaskEl = document.getElementById('btn-wb-mask');
  const btnWbRestoreEl = document.getElementById('btn-wb-restore');
  const btnWbCopyEl = document.getElementById('btn-wb-copy');
  const btnClearVaultEl = document.getElementById('btn-clear-vault');
  const vaultListEl = document.getElementById('vault-list');

  const customFormEl = document.getElementById('custom-rule-form');
  const crNameEl = document.getElementById('cr-name');
  const crPrefixEl = document.getElementById('cr-prefix');
  const crPatternEl = document.getElementById('cr-pattern');
  const customRulesListEl = document.getElementById('custom-rules-list');
  const whitelistListEl = document.getElementById('whitelist-list');
  const btnExportConfigEl = document.getElementById('btn-export-config');
  const importConfigInputEl = document.getElementById('import-config-input');
  const btnClearIgnoredEl = document.getElementById('btn-clear-ignored');

  function showToast(msg, isWarn) {
    if (toastTimeout) clearTimeout(toastTimeout);
    toastEl.textContent = msg;
    toastEl.className = isWarn ? 'toast warn' : 'toast';
    toastEl.hidden = false;
    toastTimeout = setTimeout(function () {
      toastEl.hidden = true;
    }, 3200);
  }

  function sendBg(payload) {
    return new Promise(function (resolve) {
      chrome.runtime.sendMessage(payload, function (resp) {
        if (chrome.runtime.lastError) {
          resolve(null);
          return;
        }
        resolve(resp || null);
      });
    });
  }

  async function saveSettings() {
    await chrome.storage.local.set({ settings: settings });
  }

  function downloadFile(filename, text, mime) {
    const blob = new Blob([text], { type: mime || 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(function () {
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    }, 150);
  }

  function isWhitelisted(host) {
    if (!host) return false;
    const h = host.toLowerCase();
    return settings.whitelistedDomains.some(function (d) {
      const item = d.toLowerCase();
      return h === item || h.endsWith('.' + item);
    });
  }

  function renderVaultStatus() {
    const tokens = Object.keys(vault.tokenToValue || {});
    vaultSummaryEl.textContent = '内存保险箱：' + tokens.length + ' 个占位符';
    vaultDotEl.classList.toggle('active', tokens.length > 0);

    vaultListEl.innerHTML = '';
    if (tokens.length === 0) {
      vaultListEl.innerHTML = '<div class="empty-hint">暂无缓存映射，网页粘贴脱敏后将在此显示</div>';
      return;
    }

    tokens.forEach(function (tok) {
      const rawVal = vault.tokenToValue[tok];
      const row = document.createElement('div');
      row.className = 'vault-item';
      row.innerHTML = '<span class="token-code"></span><span class="secret-mask"></span>';
      row.querySelector('.token-code').textContent = tok;
      row.querySelector('.secret-mask').textContent = Core.maskPreviewValue(rawVal);
      vaultListEl.appendChild(row);
    });
  }

  function renderGuardPanel() {
    toggleEnabledEl.checked = !!settings.enabled;
    toggleAutoRestoreEl.checked = !!settings.autoRestoreOnCopy;

    document.querySelectorAll('#default-mode-group .mode-pill').forEach(function (pill) {
      pill.classList.toggle(
        'active',
        pill.getAttribute('data-mode') === (settings.maskMode || 'placeholder')
      );
    });

    if (!activeHostname) {
      currentDomainEl.textContent = '系统页面 / 本地标签页';
      btnToggleDomainEl.textContent = '无需拦截';
      btnToggleDomainEl.disabled = true;
    } else {
      btnToggleDomainEl.disabled = false;
      const whitelisted = isWhitelisted(activeHostname);
      currentDomainEl.textContent =
        activeHostname + (whitelisted ? ' (已信任)' : ' (守护中)');
      btnToggleDomainEl.textContent = whitelisted ? '恢复守护' : '加入白名单';
    }

    categoryListEl.innerHTML = '';
    Object.keys(Core.CATEGORY_META).forEach(function (catId) {
      const meta = Core.CATEGORY_META[catId];
      const label = document.createElement('label');
      label.className = 'rule-row';

      const textDiv = document.createElement('div');
      textDiv.className = 'rule-text';

      const nameDiv = document.createElement('div');
      nameDiv.className = 'rule-name';
      nameDiv.textContent = meta.name;

      const descDiv = document.createElement('div');
      descDiv.className = 'rule-desc';
      descDiv.textContent = meta.desc;

      textDiv.appendChild(nameDiv);
      textDiv.appendChild(descDiv);

      const input = document.createElement('input');
      input.type = 'checkbox';
      input.className = 'accent-check';
      input.checked = settings.categories[catId] !== false;
      input.addEventListener('change', async function () {
        settings.categories[catId] = input.checked;
        await saveSettings();
      });

      label.appendChild(textDiv);
      label.appendChild(input);
      categoryListEl.appendChild(label);
    });

    statPastesEl.textContent = String((settings.stats && settings.stats.interceptedPastes) || 0);
    statMaskedEl.textContent = String((settings.stats && settings.stats.maskedSecrets) || 0);
    statRestoredEl.textContent = String((settings.stats && settings.stats.restoredSecrets) || 0);
  }

  function renderCustomPanel() {
    customRulesListEl.innerHTML = '';
    if (!settings.customRules || settings.customRules.length === 0) {
      customRulesListEl.innerHTML = '<div class="empty-hint">暂无自定义正则规则</div>';
    } else {
      settings.customRules.forEach(function (rule, idx) {
        const row = document.createElement('div');
        row.className = 'custom-item';

        const left = document.createElement('div');
        left.innerHTML =
          '<strong></strong> <span class="token-code"></span><div class="rule-desc"></div>';
        left.querySelector('strong').textContent = rule.name;
        left.querySelector('.token-code').textContent = '{{' + rule.tokenPrefix + '_N}}';
        left.querySelector('.rule-desc').textContent = '/' + rule.pattern + '/g';

        const delBtn = document.createElement('button');
        delBtn.className = 'icon-del';
        delBtn.textContent = '✕';
        delBtn.title = '删除规则';
        delBtn.addEventListener('click', async function () {
          settings.customRules.splice(idx, 1);
          await saveSettings();
          renderCustomPanel();
        });

        row.appendChild(left);
        row.appendChild(delBtn);
        customRulesListEl.appendChild(row);
      });
    }

    const ignoredCount = (settings.ignoredValues && settings.ignoredValues.length) || 0;
    btnClearIgnoredEl.textContent = '清空已忽略值 (' + ignoredCount + ')';

    whitelistListEl.innerHTML = '';
    if (!settings.whitelistedDomains || settings.whitelistedDomains.length === 0) {
      whitelistListEl.innerHTML = '<div class="empty-hint">暂无信任白名单站点</div>';
    } else {
      settings.whitelistedDomains.forEach(function (domain, idx) {
        const row = document.createElement('div');
        row.className = 'wl-item';
        const span = document.createElement('span');
        span.textContent = domain;

        const delBtn = document.createElement('button');
        delBtn.className = 'icon-del';
        delBtn.textContent = '✕';
        delBtn.title = '移除白名单';
        delBtn.addEventListener('click', async function () {
          settings.whitelistedDomains.splice(idx, 1);
          await saveSettings();
          renderCustomPanel();
          renderGuardPanel();
        });

        row.appendChild(span);
        row.appendChild(delBtn);
        whitelistListEl.appendChild(row);
      });
    }
  }

  // Tab switching
  document.querySelectorAll('.tab').forEach(function (tabBtn) {
    tabBtn.addEventListener('click', function () {
      document.querySelectorAll('.tab').forEach(function (b) {
        b.classList.remove('active');
      });
      document.querySelectorAll('.panel').forEach(function (p) {
        p.classList.remove('active');
      });
      tabBtn.classList.add('active');
      const panel = document.getElementById('panel-' + tabBtn.getAttribute('data-tab'));
      if (panel) panel.classList.add('active');
    });
  });

  // Default Mask Mode switching
  document.querySelectorAll('#default-mode-group .mode-pill').forEach(function (pill) {
    pill.addEventListener('click', async function () {
      settings.maskMode = pill.getAttribute('data-mode') || 'placeholder';
      await saveSettings();
      renderGuardPanel();
    });
  });

  toggleEnabledEl.addEventListener('change', async function () {
    settings.enabled = toggleEnabledEl.checked;
    await saveSettings();
    showToast(settings.enabled ? '✅ 已启用全局粘贴脱敏守卫' : '⏸️ 已暂停全局粘贴检测');
  });

  toggleAutoRestoreEl.addEventListener('change', async function () {
    settings.autoRestoreOnCopy = toggleAutoRestoreEl.checked;
    await saveSettings();
  });

  btnToggleDomainEl.addEventListener('click', async function () {
    if (!activeHostname) return;
    const host = activeHostname.toLowerCase();
    if (isWhitelisted(host)) {
      settings.whitelistedDomains = settings.whitelistedDomains.filter(function (d) {
        const item = d.toLowerCase();
        return !(host === item || host.endsWith('.' + item));
      });
      showToast('🛡️ 已恢复对 ' + activeHostname + ' 的粘贴保护');
    } else {
      settings.whitelistedDomains.push(host);
      showToast('已将 ' + activeHostname + ' 加入信任白名单');
    }
    await saveSettings();
    renderGuardPanel();
    renderCustomPanel();
  });

  btnRestoreClipboardEl.addEventListener('click', async function () {
    try {
      const clipText = await navigator.clipboard.readText();
      if (!clipText) {
        showToast('剪贴板为空或非文本内容', true);
        return;
      }
      const res = Core.restore(clipText, vault);
      if (res.restoredCount === 0) {
        showToast('剪贴板中未发现可还原的本次会话占位符', true);
        return;
      }
      await navigator.clipboard.writeText(res.restoredText);
      await sendBg({ type: 'RECORD_STATS', restoredSecrets: res.restoredCount });
      settings.stats.restoredSecrets =
        (settings.stats.restoredSecrets || 0) + res.restoredCount;
      renderGuardPanel();
      showToast('✨ 成功还原 ' + res.restoredCount + ' 处占位符并写回剪贴板！');
    } catch (_err) {
      showToast('无法直接读取剪贴板，请切到「工作台」粘贴还原', true);
    }
  });

  // File Import & Scrubbing
  fileScrubInputEl.addEventListener('change', function () {
    const file = fileScrubInputEl.files && fileScrubInputEl.files[0];
    if (!file) return;
    lastImportedFilename = 'masked-' + file.name;
    const reader = new FileReader();
    reader.onload = async function () {
      wbInputEl.value = String(reader.result || '');
      btnWbMaskEl.click();
    };
    reader.readAsText(file);
    fileScrubInputEl.value = '';
  });

  btnWbDownloadEl.addEventListener('click', function () {
    if (!wbInputEl.value.trim()) {
      showToast('输入框内容为空，无法下载', true);
      return;
    }
    downloadFile(lastImportedFilename, wbInputEl.value, 'text/plain;charset=utf-8');
    showToast('💾 已下载脱敏文件：' + lastImportedFilename);
  });

  btnWbMaskEl.addEventListener('click', async function () {
    const raw = wbInputEl.value;
    if (!raw.trim()) {
      showToast('请先粘贴文本或导入配置文件', true);
      return;
    }
    const red = Core.redact(raw, {
      maskMode: settings.maskMode || 'placeholder',
      categories: settings.categories,
      ignoredValues: settings.ignoredValues,
      customRules: settings.customRules,
      vault: vault
    });
    if (!red.hasSecrets) {
      showToast('未检测到敏感信息，无需脱敏');
      return;
    }
    if ((settings.maskMode || 'placeholder') === 'placeholder') {
      vault = red.vault;
      await sendBg({ type: 'SAVE_VAULT', vault: vault });
    }
    wbInputEl.value = red.maskedText;
    await sendBg({ type: 'RECORD_STATS', maskedSecrets: red.appliedCount });
    settings.stats.maskedSecrets = (settings.stats.maskedSecrets || 0) + red.appliedCount;
    renderVaultStatus();
    renderGuardPanel();
    showToast('✅ 已脱敏 ' + red.appliedCount + ' 处敏感内容');
  });

  btnWbRestoreEl.addEventListener('click', async function () {
    const raw = wbInputEl.value;
    if (!raw.trim()) {
      showToast('请先输入包含 {{...}} 占位符的文本', true);
      return;
    }
    const res = Core.restore(raw, vault);
    if (res.restoredCount === 0) {
      showToast('未找到匹配的会话占位符', true);
      return;
    }
    wbInputEl.value = res.restoredText;
    await sendBg({ type: 'RECORD_STATS', restoredSecrets: res.restoredCount });
    settings.stats.restoredSecrets = (settings.stats.restoredSecrets || 0) + res.restoredCount;
    renderGuardPanel();
    showToast('✨ 已无损还原 ' + res.restoredCount + ' 处占位符');
  });

  btnWbCopyEl.addEventListener('click', async function () {
    if (!wbInputEl.value) return;
    await navigator.clipboard.writeText(wbInputEl.value);
    showToast('📋 已复制到剪贴板');
  });

  btnClearVaultEl.addEventListener('click', async function () {
    const resp = await sendBg({ type: 'CLEAR_VAULT' });
    vault = (resp && resp.vault) || Core.createVault();
    renderVaultStatus();
    showToast('🗑️ 已清空本次会话的内存保险箱');
  });

  btnClearIgnoredEl.addEventListener('click', async function () {
    settings.ignoredValues = [];
    await saveSettings();
    renderCustomPanel();
    showToast('已重置所有已忽略的单条文本');
  });

  // Export & Import JSON configuration
  btnExportConfigEl.addEventListener('click', function () {
    const exportPayload = {
      app: 'MaskPaste',
      version: Core.VERSION,
      exportedAt: new Date().toISOString(),
      maskMode: settings.maskMode,
      categories: settings.categories,
      customRules: settings.customRules,
      whitelistedDomains: settings.whitelistedDomains
    };
    downloadFile(
      'maskpaste-rules.json',
      JSON.stringify(exportPayload, null, 2),
      'application/json;charset=utf-8'
    );
    showToast('📤 已导出规则配置 JSON');
  });

  importConfigInputEl.addEventListener('change', function () {
    const file = importConfigInputEl.files && importConfigInputEl.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = async function () {
      try {
        const parsed = JSON.parse(String(reader.result || '{}'));
        if (Array.isArray(parsed.customRules)) {
          settings.customRules = parsed.customRules.filter(function (r) {
            return r && typeof r.name === 'string' && typeof r.pattern === 'string';
          });
        }
        if (Array.isArray(parsed.whitelistedDomains)) {
          settings.whitelistedDomains = parsed.whitelistedDomains.map(String);
        }
        if (parsed.categories && typeof parsed.categories === 'object') {
          settings.categories = Object.assign({}, settings.categories, parsed.categories);
        }
        await saveSettings();
        renderGuardPanel();
        renderCustomPanel();
        showToast('✅ 已成功导入配置规则！');
      } catch (_err) {
        showToast('JSON 格式解析失败，请检查文件', true);
      }
    };
    reader.readAsText(file);
    importConfigInputEl.value = '';
  });

  customFormEl.addEventListener('submit', async function (ev) {
    ev.preventDefault();
    const name = crNameEl.value.trim();
    const prefix = crPrefixEl.value
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9_]/g, '_');
    const pattern = crPatternEl.value.trim();
    if (!name || !prefix || !pattern) return;

    try {
      const testRe = new RegExp(pattern, 'g');
      if (''.match(testRe) && ''.match(testRe)[0] === '') {
        showToast('正则表达式不可匹配空字符串', true);
        return;
      }
    } catch (err) {
      showToast('正则表达式语法错误：' + err.message, true);
      return;
    }

    settings.customRules.push({
      id: String(Date.now()),
      name: name,
      tokenPrefix: prefix,
      pattern: pattern,
      enabled: true
    });
    await saveSettings();
    crNameEl.value = '';
    crPrefixEl.value = '';
    crPatternEl.value = '';
    renderCustomPanel();
    showToast('✅ 已添加自定义规则：' + name);
  });

  (async function init() {
    try {
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      if (tabs && tabs[0] && tabs[0].url) {
        const u = new URL(tabs[0].url);
        if (u.protocol === 'http:' || u.protocol === 'https:') {
          activeHostname = u.hostname;
        }
      }
    } catch (_err) {
      activeHostname = '';
    }

    const resp = await sendBg({ type: 'GET_STATE' });
    if (resp && resp.ok) {
      if (resp.settings) settings = Object.assign({}, settings, resp.settings);
      if (resp.vault) vault = Core.createVault(resp.vault);
    }

    renderGuardPanel();
    renderVaultStatus();
    renderCustomPanel();
  })();
})();
