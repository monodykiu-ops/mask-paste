/**
 * MaskPaste Background Service Worker v1.1.0 (Manifest V3)
 * Manages the volatile in-memory Session Vault (chrome.storage.session)
 * so sensitive mappings never touch disk and remain isolated from page scripts.
 */
'use strict';

const DEFAULT_SETTINGS = {
  enabled: true,
  maskMode: 'placeholder',
  autoRestoreOnCopy: false,
  categories: {
    api_keys: true,
    credentials: true,
    network: true,
    pii: true
  },
  whitelistedDomains: [],
  ignoredValues: [],
  customRules: [],
  stats: {
    interceptedPastes: 0,
    maskedSecrets: 0,
    restoredSecrets: 0
  }
};

const EMPTY_VAULT = {
  tokenToValue: {},
  valueToToken: {},
  counters: {},
  createdAt: Date.now()
};

async function getVault() {
  try {
    if (chrome.storage && chrome.storage.session) {
      const data = await chrome.storage.session.get('vault');
      return data.vault || Object.assign({}, EMPTY_VAULT, { createdAt: Date.now() });
    }
  } catch (_err) {
    // Fallback if session storage unavailable
  }
  return Object.assign({}, EMPTY_VAULT, { createdAt: Date.now() });
}

async function setVault(vault) {
  const safeVault = vault || Object.assign({}, EMPTY_VAULT, { createdAt: Date.now() });
  if (chrome.storage && chrome.storage.session) {
    await chrome.storage.session.set({ vault: safeVault });
  }
  await updateBadge(safeVault);
  return safeVault;
}

async function updateBadge(vaultParam) {
  try {
    const settingsData = await chrome.storage.local.get('settings');
    const settings = Object.assign({}, DEFAULT_SETTINGS, settingsData.settings || {});
    if (!settings.enabled) {
      await chrome.action.setBadgeText({ text: 'OFF' });
      await chrome.action.setBadgeBackgroundColor({ color: '#64748b' });
      return;
    }

    const vault = vaultParam || (await getVault());
    const count = Object.keys((vault && vault.tokenToValue) || {}).length;
    if (count > 0) {
      await chrome.action.setBadgeText({ text: String(count) });
      await chrome.action.setBadgeBackgroundColor({ color: '#10b981' });
    } else {
      await chrome.action.setBadgeText({ text: '' });
    }
  } catch (_err) {
    // Ignore badge update errors during lifecycle transitions
  }
}

async function getSettings() {
  const data = await chrome.storage.local.get('settings');
  const stored = data.settings || {};
  return {
    enabled: stored.enabled !== undefined ? stored.enabled : DEFAULT_SETTINGS.enabled,
    maskMode: stored.maskMode || DEFAULT_SETTINGS.maskMode,
    autoRestoreOnCopy:
      stored.autoRestoreOnCopy !== undefined
        ? stored.autoRestoreOnCopy
        : DEFAULT_SETTINGS.autoRestoreOnCopy,
    categories: Object.assign({}, DEFAULT_SETTINGS.categories, stored.categories || {}),
    whitelistedDomains: Array.isArray(stored.whitelistedDomains) ? stored.whitelistedDomains : [],
    ignoredValues: Array.isArray(stored.ignoredValues) ? stored.ignoredValues : [],
    customRules: Array.isArray(stored.customRules) ? stored.customRules : [],
    stats: Object.assign({}, DEFAULT_SETTINGS.stats, stored.stats || {})
  };
}

chrome.runtime.onInstalled.addListener(async function () {
  const existing = await chrome.storage.local.get('settings');
  if (!existing.settings) {
    await chrome.storage.local.set({ settings: DEFAULT_SETTINGS });
  } else {
    const merged = await getSettings();
    await chrome.storage.local.set({ settings: merged });
  }
  if (chrome.storage && chrome.storage.session && chrome.storage.session.setAccessLevel) {
    await chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
  }
  await updateBadge();
});

chrome.runtime.onStartup.addListener(async function () {
  await updateBadge();
});

chrome.storage.onChanged.addListener(function (changes, areaName) {
  if (areaName === 'local' && changes.settings) {
    updateBadge();
  }
});

chrome.runtime.onMessage.addListener(function (message, _sender, sendResponse) {
  if (!message || typeof message.type !== 'string') {
    return false;
  }

  (async function () {
    switch (message.type) {
      case 'GET_STATE': {
        const [settings, vault] = await Promise.all([getSettings(), getVault()]);
        sendResponse({ ok: true, settings: settings, vault: vault });
        break;
      }

      case 'GET_VAULT': {
        const vault = await getVault();
        sendResponse({ ok: true, vault: vault });
        break;
      }

      case 'SAVE_VAULT': {
        const saved = await setVault(message.vault);
        sendResponse({ ok: true, vault: saved });
        break;
      }

      case 'CLEAR_VAULT': {
        const fresh = {
          tokenToValue: {},
          valueToToken: {},
          counters: {},
          createdAt: Date.now()
        };
        await setVault(fresh);
        sendResponse({ ok: true, vault: fresh });
        break;
      }

      case 'RECORD_STATS': {
        const settings = await getSettings();
        settings.stats.interceptedPastes += Number(message.interceptedPastes || 0);
        settings.stats.maskedSecrets += Number(message.maskedSecrets || 0);
        settings.stats.restoredSecrets += Number(message.restoredSecrets || 0);
        await chrome.storage.local.set({ settings: settings });
        sendResponse({ ok: true, stats: settings.stats });
        break;
      }

      case 'WHITELIST_DOMAIN': {
        const domain = String(message.domain || '').trim().toLowerCase();
        const settings = await getSettings();
        if (domain && settings.whitelistedDomains.indexOf(domain) === -1) {
          settings.whitelistedDomains.push(domain);
          await chrome.storage.local.set({ settings: settings });
        }
        sendResponse({ ok: true, settings: settings });
        break;
      }

      case 'IGNORE_VALUE': {
        const val = String(message.value || '');
        const settings = await getSettings();
        if (val && settings.ignoredValues.indexOf(val) === -1) {
          settings.ignoredValues.push(val);
          if (settings.ignoredValues.length > 200) {
            settings.ignoredValues.shift();
          }
          await chrome.storage.local.set({ settings: settings });
        }
        sendResponse({ ok: true, settings: settings });
        break;
      }

      default:
        sendResponse({ ok: false, error: 'Unknown message type: ' + message.type });
    }
  })().catch(function (err) {
    sendResponse({ ok: false, error: String(err && err.message ? err.message : err) });
  });

  return true;
});
