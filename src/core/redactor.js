/**
 * MaskPaste Core — Local-first Sensitive Text Scanner & Reversible Redactor
 * Zero dependencies. Compatible with Browser Content Scripts, Extension Pages, Web Demo, and Node/CommonJS.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.MaskPasteCore = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const TOKEN_REGEX = /\{\{[A-Z0-9_]+_\d+\}\}/g;
  const EXACT_TOKEN_REGEX = /^\{\{[A-Z0-9_]+_\d+\}\}$/;

  // Common dummy/documentation values that should not trigger false alarms
  const DUMMY_VALUE_PATTERNS = [
    /^x{4,}$/i,
    /^\*{4,}$/,
    /^\.{4,}$/,
    /^your[_-]/i,
    /[_-]here$/i,
    /^changeme$/i,
    /^replace[_-]?me$/i,
    /^example/i,
    /^dummy/i,
    /^sample/i,
    /^placeholder/i,
    /^todo$/i,
    /^none$/i,
    /^null$/i,
    /^undefined$/i,
    /^true$/i,
    /^false$/i,
    /^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/, // Shell/env variable reference like $API_KEY or ${SECRET}
    /^<[^>]+>$/ // Angle-bracket doc placeholder like <YOUR_API_KEY>
  ];

  const IGNORED_IPS = new Set([
    '0.0.0.0',
    '127.0.0.1',
    '255.255.255.0',
    '255.255.255.255',
    '1.1.1.1',
    '8.8.8.8',
    '8.8.4.4'
  ]);

  const IGNORED_EMAIL_DOMAINS = new Set([
    'example.com',
    'example.org',
    'example.net',
    'test.com',
    'localhost',
    'users.noreply.github.com'
  ]);

  const DEFAULT_CATEGORIES = {
    api_keys: true,
    credentials: true,
    network: true,
    pii: true
  };

  const CATEGORY_META = {
    api_keys: {
      id: 'api_keys',
      name: 'API 密钥与云凭证',
      nameEn: 'API Keys & Cloud Tokens',
      desc: 'OpenAI, Anthropic, GitHub, AWS, Google, Stripe, Slack, HuggingFace 等'
    },
    credentials: {
      id: 'credentials',
      name: '私钥、密码与环境变量',
      nameEn: 'Private Keys, DB URLs & Env Secrets',
      desc: 'PEM 私钥, JWT, Bearer Token, 数据库连接密码, .env / JSON 敏感键值'
    },
    network: {
      id: 'network',
      name: 'IPv4 地址',
      nameEn: 'IPv4 Addresses',
      desc: '服务器公网与内网 IP（自动忽略 127.0.0.1 / 0.0.0.0 与版本号）'
    },
    pii: {
      id: 'pii',
      name: '邮箱与手机号',
      nameEn: 'Emails & Phone Numbers',
      desc: '真实电子邮箱与 11 位手机号（自动忽略 example.com 等示例地址）'
    }
  };

  /**
   * Built-in detection rules.
   * If `valueGroup` is specified, only that capture group's span is masked, preserving surrounding syntax!
   */
  const BUILTIN_RULES = [
    {
      id: 'private_key',
      label: 'PEM 私钥',
      tokenPrefix: 'PRIVATE_KEY',
      category: 'credentials',
      priority: 100,
      pattern: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]{16,}?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g
    },
    {
      id: 'anthropic_key',
      label: 'Anthropic Key',
      tokenPrefix: 'ANTHROPIC_KEY',
      category: 'api_keys',
      priority: 95,
      pattern: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g
    },
    {
      id: 'openai_key',
      label: 'OpenAI / API Key',
      tokenPrefix: 'OPENAI_KEY',
      category: 'api_keys',
      priority: 92,
      pattern: /\bsk-(?!ant-)(?:proj-|svcacct-|live_|test_)?[A-Za-z0-9_-]{20,}\b/g
    },
    {
      id: 'github_token',
      label: 'GitHub Token',
      tokenPrefix: 'GITHUB_TOKEN',
      category: 'api_keys',
      priority: 94,
      pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{24,})\b/g
    },
    {
      id: 'gitlab_token',
      label: 'GitLab Token',
      tokenPrefix: 'GITLAB_TOKEN',
      category: 'api_keys',
      priority: 94,
      pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/g
    },
    {
      id: 'huggingface_token',
      label: 'HuggingFace Token',
      tokenPrefix: 'HF_TOKEN',
      category: 'api_keys',
      priority: 93,
      pattern: /\bhf_[A-Za-z0-9]{24,}\b/g
    },
    {
      id: 'aws_access_key',
      label: 'AWS Access Key',
      tokenPrefix: 'AWS_KEY',
      category: 'api_keys',
      priority: 93,
      pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g
    },
    {
      id: 'google_api_key',
      label: 'Google API Key',
      tokenPrefix: 'GOOGLE_KEY',
      category: 'api_keys',
      priority: 93,
      pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g
    },
    {
      id: 'stripe_key',
      label: 'Stripe Key',
      tokenPrefix: 'STRIPE_KEY',
      category: 'api_keys',
      priority: 94,
      pattern: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b/g
    },
    {
      id: 'slack_token',
      label: 'Slack Token',
      tokenPrefix: 'SLACK_TOKEN',
      category: 'api_keys',
      priority: 93,
      pattern: /\bxox[baprs]-[0-9A-Za-z-]{18,}\b/g
    },
    {
      id: 'jwt_token',
      label: 'JWT Token',
      tokenPrefix: 'JWT_TOKEN',
      category: 'credentials',
      priority: 90,
      pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b/g
    },
    {
      id: 'db_url_password',
      label: '数据库连接密码',
      tokenPrefix: 'DB_PASS',
      category: 'credentials',
      priority: 88,
      valueGroup: 2,
      pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|clickhouse):\/\/([^:\s/@'"]+):([^\s/'"]{3,})@(?=[A-Za-z0-9._-]+|\[[0-9a-fA-F:]+\])/gi
    },
    {
      id: 'bearer_token',
      label: 'Bearer 认证令牌',
      tokenPrefix: 'BEARER_TOKEN',
      category: 'credentials',
      priority: 86,
      valueGroup: 1,
      pattern: /\bAuthorization\s*[:=]\s*['"]?Bearer\s+([A-Za-z0-9._~+/-]{16,}=*)/gi
    },
    {
      id: 'basic_auth_header',
      label: 'Basic 认证凭证',
      tokenPrefix: 'BASIC_AUTH',
      category: 'credentials',
      priority: 85,
      valueGroup: 1,
      pattern: /\bAuthorization\s*[:=]\s*['"]?Basic\s+([A-Za-z0-9+/]{12,}={0,2})/gi
    },
    {
      id: 'cli_password_flag',
      label: '命令行密码参数',
      tokenPrefix: 'CLI_SECRET',
      category: 'credentials',
      priority: 83,
      valueGroup: 2,
      pattern: /(?:--(?:password|passwd|secret|api-key|token)(?:\s+|=)|-p\s+)(['"]?)([^\s'"]{6,})\1/gi
    },
    {
      id: 'env_secret_assignment',
      label: '环境变量密钥',
      tokenPrefix: 'ENV_SECRET',
      category: 'credentials',
      priority: 80,
      valueGroup: 3,
      pattern: /(?:^|[\r\n]|export\s+)([A-Z][A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|CLIENT_SECRET|AUTH_KEY|MASTER_KEY|SIGNING_KEY)[A-Z0-9_]*)\s*=\s*(['"]?)([^\s'"#\r\n]{6,})\2/g
    },
    {
      id: 'json_yaml_secret',
      label: '配置文件密钥',
      tokenPrefix: 'CONFIG_SECRET',
      category: 'credentials',
      priority: 78,
      valueGroup: 2,
      pattern: /(["']?[A-Za-z0-9_.-]*(?:client_?secret|api_?secret|api_?key|access_?token|refresh_?token|private_?key|auth_?token|db_?password|redis_?password|secret_?key|password|passwd)[A-Za-z0-9_.-]*["']?\s*:\s*["'])([^"'\r\n]{6,})(["'])/gi
    },
    {
      id: 'email_address',
      label: '电子邮箱',
      tokenPrefix: 'EMAIL',
      category: 'pii',
      priority: 65,
      pattern: /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,12})\b/g,
      validate: function (value, fullMatch, groups, text, start) {
        const domain = (groups[0] || '').toLowerCase();
        if (IGNORED_EMAIL_DOMAINS.has(domain)) return false;
        if (domain.endsWith('.example.com') || domain.endsWith('.local') || domain.endsWith('.invalid')) {
          return false;
        }
        // Skip package versions like @types/node@1.2.3 (handled by TLD letters) or git ssh git@github.com
        if (value.toLowerCase() === 'git@github.com' || value.toLowerCase() === 'git@gitlab.com') {
          return false;
        }
        // Skip if preceded immediately by `://` (URL username without password)
        if (start >= 3 && text.slice(start - 3, start) === '://') {
          return false;
        }
        return true;
      }
    },
    {
      id: 'ipv4_address',
      label: 'IPv4 地址',
      tokenPrefix: 'IPV4',
      category: 'network',
      priority: 60,
      pattern: /\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b/g,
      validate: function (value, fullMatch, groups, text, start, end) {
        if (IGNORED_IPS.has(value)) return false;
        // Ignore version strings like v1.2.3.4 or version 1.2.3.4 or 1.2.3.4.5
        const prevChar = start > 0 ? text[start - 1] : '';
        const nextChar = end < text.length ? text[end] : '';
        if (prevChar === 'v' || prevChar === 'V' || prevChar === '.' || nextChar === '.') {
          return false;
        }
        const prefixSlice = text.slice(Math.max(0, start - 10), start).toLowerCase();
        if (/version\s*$/.test(prefixSlice) || /ver\s*$/.test(prefixSlice)) {
          return false;
        }
        return true;
      }
    },
    {
      id: 'cn_phone',
      label: '手机号码',
      tokenPrefix: 'PHONE',
      category: 'pii',
      priority: 55,
      pattern: /\b1[3-9]\d{9}\b/g,
      validate: function (value, fullMatch, groups, text, start, end) {
        // Avoid matching inside timestamps (13-digit ms timestamps often start with 17...; \b handles digits,
        // also skip if adjacent to hyphens/dots in UUIDs or build IDs)
        const prev = start > 0 ? text[start - 1] : '';
        const next = end < text.length ? text[end] : '';
        if (prev === '-' || next === '-' || prev === '/' || next === '/') {
          return false;
        }
        return true;
      }
    }
  ];

  function isDummyValue(val) {
    if (!val || typeof val !== 'string') return true;
    const trimmed = val.trim();
    if (!trimmed) return true;
    if (EXACT_TOKEN_REGEX.test(trimmed)) return true;
    for (let i = 0; i < DUMMY_VALUE_PATTERNS.length; i++) {
      if (DUMMY_VALUE_PATTERNS[i].test(trimmed)) return true;
    }
    return false;
  }

  /**
   * Computes exact [start, end] index of a capture group within a RegExp exec match.
   */
  function locateGroupSpan(match, groupIndex) {
    const fullStr = match[0];
    const targetVal = match[groupIndex];
    if (typeof targetVal !== 'string') {
      return { start: match.index, end: match.index + fullStr.length, value: fullStr };
    }
    // Search forward inside fullStr; for key-value rules the value appears after ':' or '=' or whitespace
    let searchFrom = 0;
    for (let g = 1; g < groupIndex; g++) {
      if (typeof match[g] === 'string') {
        const idx = fullStr.indexOf(match[g], searchFrom);
        if (idx !== -1) {
          searchFrom = idx + match[g].length;
        }
      }
    }
    const relStart = fullStr.indexOf(targetVal, searchFrom);
    const actualRelStart = relStart !== -1 ? relStart : fullStr.lastIndexOf(targetVal);
    return {
      start: match.index + actualRelStart,
      end: match.index + actualRelStart + targetVal.length,
      value: targetVal
    };
  }

  /**
   * Builds effective rules list from user settings (category toggles + custom regex rules).
   */
  function compileRules(options) {
    const opts = options || {};
    const categories = Object.assign({}, DEFAULT_CATEGORIES, opts.categories || {});
    const activeRules = [];

    for (let i = 0; i < BUILTIN_RULES.length; i++) {
      const rule = BUILTIN_RULES[i];
      if (categories[rule.category] !== false) {
        activeRules.push(rule);
      }
    }

    const customRules = Array.isArray(opts.customRules) ? opts.customRules : [];
    for (let j = 0; j < customRules.length; j++) {
      const cr = customRules[j];
      if (!cr || cr.enabled === false || !cr.pattern) continue;
      try {
        const flags = cr.caseInsensitive ? 'gi' : 'g';
        const regex = new RegExp(cr.pattern, flags);
        const rawPrefix = (cr.tokenPrefix || cr.name || 'CUSTOM')
          .toUpperCase()
          .replace(/[^A-Z0-9_]/g, '_')
          .replace(/^_+|_+$/g, '') || 'CUSTOM';
        activeRules.push({
          id: 'custom_' + (cr.id || j),
          label: cr.name || '自定义规则',
          tokenPrefix: rawPrefix,
          category: 'custom',
          priority: 98,
          pattern: regex
        });
      } catch (_err) {
        // Ignore invalid user regex safely
      }
    }

    return activeRules;
  }

  /**
   * Scans input text and returns non-overlapping sensitive matches sorted by start offset.
   */
  function scan(text, options) {
    if (!text || typeof text !== 'string' || text.length === 0) {
      return [];
    }
    // Cap ultra-huge pastes (> 500 KB) to prevent UI freeze while still scanning normal logs/configs
    const maxLen = (options && options.maxScanLength) || 500000;
    const targetText = text.length > maxLen ? text.slice(0, maxLen) : text;

    const rules = compileRules(options);
    const candidates = [];

    for (let r = 0; r < rules.length; r++) {
      const rule = rules[r];
      const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
      let match;
      let safetyCounter = 0;

      while ((match = regex.exec(targetText)) !== null) {
        if (++safetyCounter > 5000) break;
        if (match[0].length === 0) {
          regex.lastIndex++;
          continue;
        }

        const span = rule.valueGroup
          ? locateGroupSpan(match, rule.valueGroup)
          : { start: match.index, end: match.index + match[0].length, value: match[0] };

        if (!span.value || isDummyValue(span.value)) {
          continue;
        }

        if (typeof rule.validate === 'function') {
          const groups = match.slice(1);
          const ok = rule.validate(span.value, match[0], groups, targetText, span.start, span.end);
          if (!ok) continue;
        }

        candidates.push({
          ruleId: rule.id,
          label: rule.label,
          tokenPrefix: rule.tokenPrefix,
          category: rule.category,
          priority: rule.priority,
          start: span.start,
          end: span.end,
          value: span.value
        });
      }
    }

    if (candidates.length === 0) return [];

    // Sort by priority DESC, then start ASC, then length DESC
    candidates.sort(function (a, b) {
      if (b.priority !== a.priority) return b.priority - a.priority;
      if (a.start !== b.start) return a.start - b.start;
      return (b.end - b.start) - (a.end - a.start);
    });

    // Greedily pick non-overlapping spans
    const accepted = [];
    for (let i = 0; i < candidates.length; i++) {
      const cand = candidates[i];
      let overlaps = false;
      for (let j = 0; j < accepted.length; j++) {
        const ex = accepted[j];
        if (cand.start < ex.end && cand.end > ex.start) {
          overlaps = true;
          break;
        }
      }
      if (!overlaps) {
        accepted.push(cand);
      }
    }

    // Sort accepted matches in document order
    accepted.sort(function (a, b) {
      return a.start - b.start;
    });

    for (let k = 0; k < accepted.length; k++) {
      accepted[k].index = k;
    }

    return accepted;
  }

  /**
   * Creates or normalizes an in-memory reversible vault state object.
   */
  function createVault(initial) {
    const src = initial || {};
    return {
      tokenToValue: Object.assign({}, src.tokenToValue || {}),
      valueToToken: Object.assign({}, src.valueToToken || {}),
      counters: Object.assign({}, src.counters || {}),
      createdAt: src.createdAt || Date.now()
    };
  }

  /**
   * Assigns deterministic `{{PREFIX_N}}` placeholders to matches without mutating input vault unless requested,
   * and produces masked text + updated vault snapshot.
   *
   * @param {string} text Original text
   * @param {object} options Scan options + optional `selectedIndices` Set/Array + optional `vault`
   */
  function redact(text, options) {
    const opts = options || {};
    const vault = createVault(opts.vault);
    const matches = Array.isArray(opts.matches) ? opts.matches : scan(text, opts);

    if (matches.length === 0) {
      return {
        hasSecrets: false,
        maskedText: text,
        matches: [],
        appliedCount: 0,
        vault: vault
      };
    }

    const selectedSet = opts.selectedIndices
      ? new Set(opts.selectedIndices)
      : null;

    // Preview counters ensure each distinct value in this paste keeps a stable badge
    // even when individual checkboxes are toggled in the UI.
    const previewValueToToken = Object.assign({}, vault.valueToToken);
    const previewCounters = Object.assign({}, vault.counters);

    let cursor = 0;
    let out = '';
    let appliedCount = 0;
    const enrichedMatches = [];

    for (let i = 0; i < matches.length; i++) {
      const m = matches[i];
      const isSelected = selectedSet ? selectedSet.has(i) : true;

      let token = previewValueToToken[m.value];
      if (!token) {
        let candidateNum = (previewCounters[m.tokenPrefix] || 0) + 1;
        while (vault.tokenToValue['{{' + m.tokenPrefix + '_' + candidateNum + '}}']) {
          candidateNum++;
        }
        token = '{{' + m.tokenPrefix + '_' + candidateNum + '}}';
        previewCounters[m.tokenPrefix] = candidateNum;
        previewValueToToken[m.value] = token;
      }

      if (isSelected && !vault.valueToToken[m.value]) {
        vault.valueToToken[m.value] = token;
        vault.tokenToValue[token] = m.value;
        const numMatch = token.match(/_(\d+)\}\}$/);
        if (numMatch) {
          const parsed = parseInt(numMatch[1], 10);
          if (parsed > (vault.counters[m.tokenPrefix] || 0)) {
            vault.counters[m.tokenPrefix] = parsed;
          }
        }
      }

      const enriched = Object.assign({}, m, {
        token: token,
        selected: isSelected,
        previewValue: maskPreviewValue(m.value)
      });
      enrichedMatches.push(enriched);

      out += text.slice(cursor, m.start);
      if (isSelected) {
        out += token;
        appliedCount++;
      } else {
        out += m.value;
      }
      cursor = m.end;
    }

    out += text.slice(cursor);

    return {
      hasSecrets: matches.length > 0,
      maskedText: out,
      matches: enrichedMatches,
      appliedCount: appliedCount,
      vault: vault
    };
  }

  /**
   * Restores `{{PREFIX_N}}` placeholders in text using a vault's `tokenToValue` map.
   */
  function restore(text, vaultOrMap) {
    if (!text || typeof text !== 'string') {
      return { restoredText: text || '', restoredCount: 0, tokensRestored: [] };
    }
    const map =
      vaultOrMap && vaultOrMap.tokenToValue
        ? vaultOrMap.tokenToValue
        : vaultOrMap || {};

    let restoredCount = 0;
    const tokensRestored = [];

    const restoredText = text.replace(TOKEN_REGEX, function (token) {
      if (Object.prototype.hasOwnProperty.call(map, token)) {
        restoredCount++;
        if (tokensRestored.indexOf(token) === -1) {
          tokensRestored.push(token);
        }
        return map[token];
      }
      return token;
    });

    return {
      restoredText: restoredText,
      restoredCount: restoredCount,
      tokensRestored: tokensRestored
    };
  }

  /**
   * Finds which placeholders in `text` exist in the current vault.
   */
  function findRestorableTokens(text, vaultOrMap) {
    if (!text || typeof text !== 'string') return [];
    const map =
      vaultOrMap && vaultOrMap.tokenToValue
        ? vaultOrMap.tokenToValue
        : vaultOrMap || {};

    const found = [];
    const matches = text.match(TOKEN_REGEX);
    if (!matches) return found;

    for (let i = 0; i < matches.length; i++) {
      const tok = matches[i];
      if (Object.prototype.hasOwnProperty.call(map, tok) && found.indexOf(tok) === -1) {
        found.push(tok);
      }
    }
    return found;
  }

  /**
   * Partially masks a secret value for safe visual display in UI previews (e.g. `sk-p...3456`).
   */
  function maskPreviewValue(val) {
    if (!val) return '';
    const clean = val.replace(/\s+/g, ' ').trim();
    if (clean.length <= 8) {
      return clean.slice(0, 2) + '••••' + clean.slice(-1);
    }
    if (clean.length <= 16) {
      return clean.slice(0, 3) + '••••' + clean.slice(-3);
    }
    return clean.slice(0, 6) + '••••' + clean.slice(-4);
  }

  return {
    DEFAULT_CATEGORIES: DEFAULT_CATEGORIES,
    CATEGORY_META: CATEGORY_META,
    BUILTIN_RULES: BUILTIN_RULES,
    compileRules: compileRules,
    scan: scan,
    createVault: createVault,
    redact: redact,
    restore: restore,
    findRestorableTokens: findRestorableTokens,
    maskPreviewValue: maskPreviewValue
  };
});
