/**
 * MaskPaste Core v1.1.0 — Local-first Sensitive Text Scanner & Reversible Redactor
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

  const VERSION = '1.1.0';
  const TOKEN_REGEX = /\{\{[A-Z0-9_]+_\d+\}\}/g;
  const EXACT_TOKEN_REGEX = /^\{\{[A-Z0-9_]+_\d+\}\}$/;
  const EXACT_REDACTED_REGEX = /^\[REDACTED:[A-Z0-9_]+\]$/;

  const MASK_MODES = {
    placeholder: {
      id: 'placeholder',
      name: '可逆占位符',
      example: '{{OPENAI_KEY_1}}',
      reversible: true
    },
    partial: {
      id: 'partial',
      name: '首尾保留打码',
      example: 'sk-pro••••3456',
      reversible: false
    },
    redacted: {
      id: 'redacted',
      name: '严格合规抹除',
      example: '[REDACTED:OPENAI_KEY]',
      reversible: false
    }
  };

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

  // Key names that contain words like TOKEN or PASSWORD or SECRET as metadata settings rather than actual credentials
  const NON_SECRET_KEY_NAME_RE =
    /(?:^MAX_TOKENS$|^MIN_TOKENS$|^TOTAL_TOKENS$|^PROMPT_TOKENS$|^COMPLETION_TOKENS$|_TOKENS$|_COUNT$|_LIMIT$|_MAX$|_MIN$|_TTL$|_EXPIRY$|_EXPIRES$|_EXPIRATION$|_TIMEOUT$|_LEN$|_LENGTH$|_ALGO$|_ALGORITHM$|_HEADER$|_NAME$|_PATH$|_FILE$|_DIR$|_URL$|_URI$|_ENDPOINT$|_ENABLED$|_DISABLED$|_MODE$|_TYPE$|_POLICY$|_VERSION$|_FORMAT$)/i;

  const IGNORED_IPS = new Set([
    '0.0.0.0',
    '127.0.0.1',
    '255.255.255.0',
    '255.255.255.255',
    '1.1.1.1',
    '8.8.8.8',
    '8.8.4.4'
  ]);

  const IGNORED_IPV6 = new Set(['::', '::1', '0:0:0:0:0:0:0:1', '0:0:0:0:0:0:0:0']);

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
      name: 'API 密钥、云凭证与 Webhook',
      nameEn: 'API Keys, Cloud & Webhooks',
      desc: 'OpenAI, Claude, GitHub, AWS, 阿里云, 腾讯云, NPM, PyPI, 飞书/钉钉/企微/Slack Webhook 等'
    },
    credentials: {
      id: 'credentials',
      name: '私钥、数据库密码与配置密钥',
      nameEn: 'Private Keys, DB URLs & Config Secrets',
      desc: 'PEM 私钥, JWT, Bearer, 数据库连接密码, .env / JSON 敏感键值（智能排除 MAX_TOKENS 等参数）'
    },
    network: {
      id: 'network',
      name: 'IPv4 / IPv6 网络地址',
      nameEn: 'IPv4 & IPv6 Addresses',
      desc: '服务器公网与内网 IPv4 / IPv6（自动忽略 127.0.0.1 / ::1 与语义化版本号）'
    },
    pii: {
      id: 'pii',
      name: '隐私信息（邮箱/手机/身份证/银行卡）',
      nameEn: 'PII (Email, Phone, ID Card, Bank Card)',
      desc: '邮箱、手机号、18 位身份证（MOD 11-2 校验）与银行卡号（Luhn 校验，防订单号误报）'
    }
  };

  /**
   * Luhn Mod-10 mathematical checksum validation for bank/credit cards (13-19 digits).
   */
  function isValidLuhn(raw) {
    const digits = String(raw || '').replace(/[\s-]/g, '');
    if (!/^\d{13,19}$/.test(digits)) return false;
    // Reject uniform digit strings like 0000000000000000
    if (/^(\d)\1+$/.test(digits)) return false;
    // Common issuer prefixes: 4 (Visa), 51-55/22-27 (Mastercard), 34/37 (Amex), 62 (UnionPay), 6011/65 (Discover), 35 (JCB)
    if (!/^(?:4|5[1-5]|2[2-7]|3[47]|35|62|6011|65)/.test(digits)) return false;

    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let d = digits.charCodeAt(i) - 48;
      if (shouldDouble) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  /**
   * Chinese 18-digit Resident ID Card validator (calendar birth date + ISO 7064 MOD 11-2 check digit).
   */
  function isValidCnIdCard(raw) {
    const s = String(raw || '').toUpperCase();
    if (!/^[1-8]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dX]$/.test(s)) {
      return false;
    }
    const year = parseInt(s.slice(6, 10), 10);
    const month = parseInt(s.slice(10, 12), 10);
    const day = parseInt(s.slice(12, 14), 10);
    const dt = new Date(year, month - 1, day);
    if (dt.getFullYear() !== year || dt.getMonth() !== month - 1 || dt.getDate() !== day) {
      return false;
    }
    const weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const checkMap = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'];
    let sum = 0;
    for (let i = 0; i < 17; i++) {
      sum += (s.charCodeAt(i) - 48) * weights[i];
    }
    return checkMap[sum % 11] === s[17];
  }

  function isValidGenericKeySecret(keyName, secretVal) {
    const cleanKey = String(keyName || '')
      .replace(/^['"]|['"]$/g, '')
      .replace(/[.-]/g, '_');
    if (NON_SECRET_KEY_NAME_RE.test(cleanKey)) {
      return false;
    }
    // Pure integers (like 128000, 3600, 8080) on generic config keys are almost always numeric parameters, not secrets
    if (/^\d+$/.test(secretVal) && !/(?:PASSWORD|PASSWD|PIN)/i.test(cleanKey)) {
      return false;
    }
    return true;
  }

  /**
   * Built-in detection rules (30+ high-precision patterns).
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
      priority: 96,
      pattern: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g
    },
    {
      id: 'stripe_key',
      label: 'Stripe Key',
      tokenPrefix: 'STRIPE_KEY',
      category: 'api_keys',
      priority: 95,
      pattern: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b/g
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
      id: 'groq_key',
      label: 'Groq API Key',
      tokenPrefix: 'GROQ_KEY',
      category: 'api_keys',
      priority: 94,
      pattern: /\bgsk_[A-Za-z0-9]{36,}\b/g
    },
    {
      id: 'perplexity_key',
      label: 'Perplexity Key',
      tokenPrefix: 'PPLX_KEY',
      category: 'api_keys',
      priority: 94,
      pattern: /\bpplx-[A-Za-z0-9]{32,}\b/g
    },
    {
      id: 'replicate_token',
      label: 'Replicate Token',
      tokenPrefix: 'REPLICATE_TOKEN',
      category: 'api_keys',
      priority: 93,
      pattern: /\br8_[A-Za-z0-9]{30,}\b/g
    },
    {
      id: 'github_token',
      label: 'GitHub Token',
      tokenPrefix: 'GITHUB_TOKEN',
      category: 'api_keys',
      priority: 95,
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
      id: 'npm_token',
      label: 'NPM Access Token',
      tokenPrefix: 'NPM_TOKEN',
      category: 'api_keys',
      priority: 94,
      pattern: /\bnpm_[A-Za-z0-9]{32,}\b/g
    },
    {
      id: 'pypi_token',
      label: 'PyPI API Token',
      tokenPrefix: 'PYPI_TOKEN',
      category: 'api_keys',
      priority: 94,
      pattern: /\bpypi-[A-Za-z0-9_-]{40,}\b/g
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
      id: 'aliyun_access_key',
      label: '阿里云 AccessKey',
      tokenPrefix: 'ALIYUN_AK',
      category: 'api_keys',
      priority: 93,
      pattern: /\bLTAI[A-Za-z0-9]{12,24}\b/g
    },
    {
      id: 'tencent_secret_id',
      label: '腾讯云 SecretId',
      tokenPrefix: 'TENCENT_AK',
      category: 'api_keys',
      priority: 93,
      pattern: /\bAKID[A-Za-z0-9]{16,32}\b/g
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
      id: 'slack_token',
      label: 'Slack Token',
      tokenPrefix: 'SLACK_TOKEN',
      category: 'api_keys',
      priority: 93,
      pattern: /\bxox[baprs]-[0-9A-Za-z-]{18,}\b/g
    },
    {
      id: 'telegram_bot_token',
      label: 'Telegram Bot Token',
      tokenPrefix: 'TG_BOT_TOKEN',
      category: 'api_keys',
      priority: 92,
      pattern: /\b\d{8,11}:AA[A-Za-z0-9_-]{32,36}\b/g
    },
    {
      id: 'feishu_webhook',
      label: '飞书/Lark Webhook 密钥',
      tokenPrefix: 'FEISHU_HOOK',
      category: 'api_keys',
      priority: 92,
      valueGroup: 1,
      pattern: /https?:\/\/open\.(?:feishu\.cn|larksuite\.com)\/open-apis\/bot\/v2\/hook\/([A-Za-z0-9-]{20,})/gi
    },
    {
      id: 'dingtalk_webhook',
      label: '钉钉机器人 Webhook 密钥',
      tokenPrefix: 'DINGTALK_HOOK',
      category: 'api_keys',
      priority: 92,
      valueGroup: 1,
      pattern: /https?:\/\/oapi\.dingtalk\.com\/robot\/send\?access_token=([A-Za-z0-9_-]{24,})/gi
    },
    {
      id: 'wecom_webhook',
      label: '企微机器人 Webhook 密钥',
      tokenPrefix: 'WECOM_HOOK',
      category: 'api_keys',
      priority: 92,
      valueGroup: 1,
      pattern: /https?:\/\/qyapi\.weixin\.qq\.com\/cgi-bin\/webhook\/send\?key=([A-Za-z0-9-]{20,})/gi
    },
    {
      id: 'discord_webhook',
      label: 'Discord Webhook 密钥',
      tokenPrefix: 'DISCORD_HOOK',
      category: 'api_keys',
      priority: 92,
      valueGroup: 1,
      pattern: /https?:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/([A-Za-z0-9_-]{24,})/gi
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
      pattern: /(?:^|[\r\n]|export\s+)([A-Z][A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|CLIENT_SECRET|AUTH_KEY|MASTER_KEY|SIGNING_KEY)[A-Z0-9_]*)\s*=\s*(['"]?)([^\s'"#\r\n]{6,})\2/g,
      validate: function (value, _fullMatch, groups) {
        return isValidGenericKeySecret(groups[0], value);
      }
    },
    {
      id: 'json_yaml_secret',
      label: '配置文件密钥',
      tokenPrefix: 'CONFIG_SECRET',
      category: 'credentials',
      priority: 78,
      valueGroup: 3,
      pattern: /(["']?([A-Za-z0-9_.-]*(?:client_?secret|api_?secret|api_?key|access_?token|refresh_?token|private_?key|auth_?token|db_?password|redis_?password|secret_?key|password|passwd)[A-Za-z0-9_.-]*)["']?\s*:\s*["'])([^"'\r\n]{6,})(["'])/gi,
      validate: function (value, _fullMatch, groups) {
        return isValidGenericKeySecret(groups[1], value);
      }
    },
    {
      id: 'cn_id_card',
      label: '身份证号',
      tokenPrefix: 'ID_CARD',
      category: 'pii',
      priority: 72,
      pattern: /\b[1-8]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b/g,
      validate: function (value) {
        return isValidCnIdCard(value);
      }
    },
    {
      id: 'credit_card',
      label: '银行卡/信用卡号',
      tokenPrefix: 'BANK_CARD',
      category: 'pii',
      priority: 70,
      pattern: /\b(?:\d[ -]*?){13,19}\b/g,
      validate: function (value, _full, _groups, text, start, end) {
        const prev = start > 0 ? text[start - 1] : '';
        const next = end < text.length ? text[end] : '';
        if (prev === '.' || next === '.' || prev === '/' || next === '/') return false;
        return isValidLuhn(value);
      }
    },
    {
      id: 'email_address',
      label: '电子邮箱',
      tokenPrefix: 'EMAIL',
      category: 'pii',
      priority: 65,
      pattern: /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,12})\b/g,
      validate: function (value, _fullMatch, groups, text, start) {
        const domain = (groups[0] || '').toLowerCase();
        if (IGNORED_EMAIL_DOMAINS.has(domain)) return false;
        if (domain.endsWith('.example.com') || domain.endsWith('.local') || domain.endsWith('.invalid')) {
          return false;
        }
        if (value.toLowerCase() === 'git@github.com' || value.toLowerCase() === 'git@gitlab.com') {
          return false;
        }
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
      validate: function (value, _fullMatch, _groups, text, start, end) {
        if (IGNORED_IPS.has(value)) return false;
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
      id: 'ipv6_address',
      label: 'IPv6 地址',
      tokenPrefix: 'IPV6',
      category: 'network',
      priority: 58,
      pattern: /\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b/g,
      validate: function (value) {
        const lower = value.toLowerCase();
        if (IGNORED_IPV6.has(lower)) return false;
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
      validate: function (_value, _fullMatch, _groups, text, start, end) {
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
    if (EXACT_TOKEN_REGEX.test(trimmed) || EXACT_REDACTED_REGEX.test(trimmed)) return true;
    for (let i = 0; i < DUMMY_VALUE_PATTERNS.length; i++) {
      if (DUMMY_VALUE_PATTERNS[i].test(trimmed)) return true;
    }
    return false;
  }

  function locateGroupSpan(match, groupIndex) {
    const fullStr = match[0];
    const targetVal = match[groupIndex];
    if (typeof targetVal !== 'string') {
      return { start: match.index, end: match.index + fullStr.length, value: fullStr };
    }
    let searchFrom = 0;
    for (let g = 1; g < groupIndex; g++) {
      if (typeof match[g] === 'string' && fullStr.indexOf(match[g], searchFrom) === searchFrom) {
        searchFrom += match[g].length;
      } else if (typeof match[g] === 'string') {
        const idx = fullStr.indexOf(match[g], searchFrom);
        if (idx !== -1 && idx + match[g].length <= fullStr.lastIndexOf(targetVal)) {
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
        const rawPrefix =
          (cr.tokenPrefix || cr.name || 'CUSTOM')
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

  function scan(text, options) {
    if (!text || typeof text !== 'string' || text.length === 0) {
      return [];
    }
    const opts = options || {};
    const maxLen = opts.maxScanLength || 500000;
    const targetText = text.length > maxLen ? text.slice(0, maxLen) : text;
    const ignoredSet = Array.isArray(opts.ignoredValues) ? new Set(opts.ignoredValues) : null;

    const rules = compileRules(opts);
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
        if (ignoredSet && ignoredSet.has(span.value)) {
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

    candidates.sort(function (a, b) {
      if (b.priority !== a.priority) return b.priority - a.priority;
      if (a.start !== b.start) return a.start - b.start;
      return b.end - b.start - (a.end - a.start);
    });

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

    accepted.sort(function (a, b) {
      return a.start - b.start;
    });

    for (let k = 0; k < accepted.length; k++) {
      accepted[k].index = k;
    }

    return accepted;
  }

  function createVault(initial) {
    const src = initial || {};
    return {
      tokenToValue: Object.assign({}, src.tokenToValue || {}),
      valueToToken: Object.assign({}, src.valueToToken || {}),
      counters: Object.assign({}, src.counters || {}),
      createdAt: src.createdAt || Date.now()
    };
  }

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

  function formatReplacement(token, rawValue, tokenPrefix, maskMode) {
    if (maskMode === 'partial') {
      return maskPreviewValue(rawValue);
    }
    if (maskMode === 'redacted') {
      return '[REDACTED:' + tokenPrefix + ']';
    }
    return token;
  }

  /**
   * Redacts sensitive matches in `text`, supporting `maskMode`: 'placeholder' | 'partial' | 'redacted',
   * and returns structured `diffSegments` for inline before/after comparison UIs.
   */
  function redact(text, options) {
    const opts = options || {};
    const maskMode = MASK_MODES[opts.maskMode] ? opts.maskMode : 'placeholder';
    const vault = createVault(opts.vault);
    const matches = Array.isArray(opts.matches) ? opts.matches : scan(text, opts);

    if (matches.length === 0) {
      return {
        hasSecrets: false,
        maskMode: maskMode,
        maskedText: text,
        matches: [],
        diffSegments: [{ type: 'text', value: text }],
        appliedCount: 0,
        vault: vault
      };
    }

    const selectedSet = opts.selectedIndices ? new Set(opts.selectedIndices) : null;
    const previewValueToToken = Object.assign({}, vault.valueToToken);
    const previewCounters = Object.assign({}, vault.counters);

    let cursor = 0;
    let out = '';
    let appliedCount = 0;
    const enrichedMatches = [];
    const diffSegments = [];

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

      if (maskMode === 'placeholder' && isSelected && !vault.valueToToken[m.value]) {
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

      const replacement = formatReplacement(token, m.value, m.tokenPrefix, maskMode);
      const previewVal = maskPreviewValue(m.value);

      const enriched = Object.assign({}, m, {
        token: token,
        replacement: replacement,
        selected: isSelected,
        previewValue: previewVal
      });
      enrichedMatches.push(enriched);

      if (m.start > cursor) {
        const plainChunk = text.slice(cursor, m.start);
        out += plainChunk;
        diffSegments.push({ type: 'text', value: plainChunk });
      }

      if (isSelected) {
        out += replacement;
        appliedCount++;
      } else {
        out += m.value;
      }

      diffSegments.push({
        type: 'secret',
        index: i,
        label: m.label,
        raw: m.value,
        previewRaw: previewVal,
        replacement: replacement,
        selected: isSelected
      });

      cursor = m.end;
    }

    if (cursor < text.length) {
      const tail = text.slice(cursor);
      out += tail;
      diffSegments.push({ type: 'text', value: tail });
    }

    return {
      hasSecrets: matches.length > 0,
      maskMode: maskMode,
      maskedText: out,
      matches: enrichedMatches,
      diffSegments: diffSegments,
      appliedCount: appliedCount,
      vault: vault
    };
  }

  function restore(text, vaultOrMap) {
    if (!text || typeof text !== 'string') {
      return { restoredText: text || '', restoredCount: 0, tokensRestored: [] };
    }
    const map =
      vaultOrMap && vaultOrMap.tokenToValue ? vaultOrMap.tokenToValue : vaultOrMap || {};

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

  function findRestorableTokens(text, vaultOrMap) {
    if (!text || typeof text !== 'string') return [];
    const map =
      vaultOrMap && vaultOrMap.tokenToValue ? vaultOrMap.tokenToValue : vaultOrMap || {};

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

  return {
    VERSION: VERSION,
    MASK_MODES: MASK_MODES,
    DEFAULT_CATEGORIES: DEFAULT_CATEGORIES,
    CATEGORY_META: CATEGORY_META,
    BUILTIN_RULES: BUILTIN_RULES,
    isValidLuhn: isValidLuhn,
    isValidCnIdCard: isValidCnIdCard,
    compileRules: compileRules,
    scan: scan,
    createVault: createVault,
    redact: redact,
    restore: restore,
    findRestorableTokens: findRestorableTokens,
    maskPreviewValue: maskPreviewValue
  };
});
