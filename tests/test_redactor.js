/**
 * MaskPaste Core v1.1.0 Unit Test Suite
 * Zero dependencies — runs in Node.js (`node tests/test_redactor.js`) or Browser (`tests/test-runner.html`).
 */
(function (root) {
  'use strict';

  const Core =
    typeof module === 'object' && module.exports
      ? require('../src/core/redactor.js')
      : root.MaskPasteCore;

  const results = [];

  function assert(condition, message) {
    if (!condition) {
      throw new Error('Assertion failed: ' + message);
    }
  }

  function test(name, fn) {
    try {
      fn();
      results.push({ name: name, ok: true });
    } catch (err) {
      results.push({ name: name, ok: false, error: err.message || String(err) });
    }
  }

  // 1. API Keys Detection (prefixes joined dynamically to avoid GitHub Push Protection false alerts)
  test('Detects OpenAI, Anthropic, GitHub, AWS, and Stripe keys', function () {
    const sample = [
      'openai = ' + 'sk-proj-' + 'AbCdEfGhIjKlMnOpQrStUvWxYz123456',
      'claude = ' + 'sk-ant-api03-' + 'ZyXwVuTsRqPoNmLkJiHgFeDcBa987654',
      'gh = ' + 'ghp_' + '1234567890abcdefghijklmnopQRSTUV',
      'aws = ' + 'AKIA' + 'IOSFODNN7EXAMPLE',
      'stripe = ' + 'sk_live_' + '51N9xYzAbCdEfGhIjKlMnOpQrStUv'
    ].join('\n');

    const res = Core.redact(sample);
    assert(res.hasSecrets === true, 'Should detect secrets');
    assert(res.appliedCount === 5, 'Expected 5 masked items, got ' + res.appliedCount);
    assert(res.maskedText.includes('{{OPENAI_KEY_1}}'), 'Missing OPENAI_KEY_1');
    assert(res.maskedText.includes('{{ANTHROPIC_KEY_1}}'), 'Missing ANTHROPIC_KEY_1');
    assert(res.maskedText.includes('{{GITHUB_TOKEN_1}}'), 'Missing GITHUB_TOKEN_1');
    assert(res.maskedText.includes('{{AWS_KEY_1}}'), 'Missing AWS_KEY_1');
    assert(res.maskedText.includes('{{STRIPE_KEY_1}}'), 'Missing STRIPE_KEY_1');

    const restored = Core.restore(res.maskedText, res.vault);
    assert(restored.restoredText === sample, 'Restored text must equal original sample');
  });

  // 2. Targeted Sub-span Redaction (DB URLs with '@' inside password, Bearer headers, .env, JSON)
  test('Preserves surrounding syntax when masking DB passwords, Bearer tokens, and .env secrets', function () {
    const sample = [
      'DATABASE_URL=postgres://admin_user:S3cr3tP@ssw0rd99@10.20.30.40:5432/orders',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.SignHash1234567890',
      'APP_MASTER_SECRET="MySuperSecretKey998877"',
      '{"client_secret": "9f8e7d6c5b4a3210fedcba"}'
    ].join('\n');

    const res = Core.redact(sample);
    assert(
      res.maskedText.includes('postgres://admin_user:{{DB_PASS_1}}@{{IPV4_1}}:5432/orders'),
      'DB URL syntax should be preserved: ' + res.maskedText
    );
    assert(
      res.maskedText.includes('APP_MASTER_SECRET="{{ENV_SECRET_1}}"'),
      'Env variable name & quotes should be preserved: ' + res.maskedText
    );
    assert(
      res.maskedText.includes('"client_secret": "{{CONFIG_SECRET_1}}"'),
      'JSON key should be preserved: ' + res.maskedText
    );

    const restored = Core.restore(res.maskedText, res.vault);
    assert(restored.restoredText === sample, 'Sub-span restoration must be 100% lossless');
  });

  // 3. Deterministic Token Reuse Across Same & Multi-turn Pastes
  test('Reuses identical placeholder for repeated values within and across pastes', function () {
    const text1 = 'Primary: 192.168.10.55, Failover: 192.168.10.56, Check: 192.168.10.55';
    const r1 = Core.redact(text1);
    assert(
      r1.maskedText === 'Primary: {{IPV4_1}}, Failover: {{IPV4_2}}, Check: {{IPV4_1}}',
      'Unexpected repeated IP mapping: ' + r1.maskedText
    );

    const text2 = 'Connecting again to 192.168.10.56 and 192.168.10.99';
    const r2 = Core.redact(text2, { vault: r1.vault });
    assert(
      r2.maskedText === 'Connecting again to {{IPV4_2}} and {{IPV4_3}}',
      'Cross-paste vault reuse failed: ' + r2.maskedText
    );
  });

  // 4. False-Positive Filtering (loopback IPs, versions, dummy values, example emails, MAX_TOKENS)
  test('Ignores loopback IPs, versions, example emails, dummy values, and MAX_TOKENS metadata', function () {
    const benign = [
      'Listening on http://127.0.0.1:3000 and 0.0.0.0:8080 and ::1',
      'Upgraded package to v1.2.3.4 (version 2.4.6.8)',
      'Contact user@example.com or git@github.com',
      'API_KEY=your_api_key_here',
      'DB_PASSWORD=changeme',
      'SECRET_TOKEN=${ENV_TOKEN}',
      'MAX_TOKENS=128000',
      'TOKEN_EXPIRY=3600s',
      'PASSWORD_POLICY=strict_argon2id',
      '{"max_tokens": "409600", "token_endpoint": "https://auth.internal/oauth"}'
    ].join('\n');

    const matches = Core.scan(benign);
    assert(matches.length === 0, 'Expected 0 false positives, got ' + JSON.stringify(matches));
  });

  // 5. Partial Checkbox Selection Stability
  test('Unchecking first occurrence keeps distinct preview tokens and only vaults selected items', function () {
    const sample = 'nodeA=10.0.1.11 nodeB=10.0.1.22';
    const matches = Core.scan(sample);
    const red = Core.redact(sample, {
      matches: matches,
      selectedIndices: [1]
    });

    assert(red.maskedText === 'nodeA=10.0.1.11 nodeB={{IPV4_2}}', 'Got: ' + red.maskedText);
    assert(!red.vault.valueToToken['10.0.1.11'], 'Unselected secret must not enter vault');
    assert(red.vault.valueToToken['10.0.1.22'] === '{{IPV4_2}}', 'Selected secret must enter vault');
  });

  // 6. Custom User Regex Rules
  test('Supports user-defined custom regex rules', function () {
    const text = 'Assigned ticket to EMP-849201 on host corp-db-01';
    const red = Core.redact(text, {
      customRules: [
        { id: '1', name: 'Employee ID', tokenPrefix: 'EMP_ID', pattern: 'EMP-\\d{6}', enabled: true }
      ]
    });
    assert(
      red.maskedText === 'Assigned ticket to {{EMP_ID_1}} on host corp-db-01',
      'Custom rule failed: ' + red.maskedText
    );
  });

  // 7. v1.1 Cloud, AI & China Collaboration Webhooks (Feishu, DingTalk, Aliyun, Tencent, Groq, NPM)
  test('Detects Aliyun/Tencent AKs, Groq/NPM tokens, and masks Feishu/DingTalk webhook tokens cleanly', function () {
    const sample = [
      'ak = ' + 'LTAI' + '5t8gH9kLmNpQrStUvWxY',
      'tak = ' + 'AKID' + '9z8y7x6w5v4u3t2s1r0qAbCdEf',
      'groq = ' + 'gsk_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz1234567890ABCD',
      'npm = ' + 'npm_' + '1234567890abcdefghijklmnopQRSTUVWXyz',
      'feishu = https://open.feishu.cn/open-apis/bot/v2/hook/9f8e7d6c-5b4a-3210-fedc-ba9876543210',
      'ding = https://oapi.dingtalk.com/robot/send?access_token=a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6'
    ].join('\n');

    const res = Core.redact(sample);
    assert(res.appliedCount === 6, 'Expected 6 cloud/webhook matches, got ' + res.appliedCount);
    assert(
      res.maskedText.includes('https://open.feishu.cn/open-apis/bot/v2/hook/{{FEISHU_HOOK_1}}'),
      'Feishu URL structure should remain visible: ' + res.maskedText
    );
    assert(
      res.maskedText.includes('https://oapi.dingtalk.com/robot/send?access_token={{DINGTALK_HOOK_1}}'),
      'DingTalk URL structure should remain visible: ' + res.maskedText
    );
    assert(Core.restore(res.maskedText, res.vault).restoredText === sample, 'Lossless restore failed');
  });

  // 8. v1.1 Mathematical Checksum Validators (Luhn Bank Card & MOD 11-2 Chinese ID Card)
  test('Validates Luhn bank cards and MOD 11-2 ID cards while rejecting random order IDs', function () {
    // 6222021234567890128 passes Luhn; 110105199003078510 passes ISO 7064 MOD 11-2 (sum=254, 254%11=1 -> '0')
    // 2026121500018899 fails Luhn; 110105199003078515 fails MOD 11-2
    const text = [
      'card=6222021234567890128',
      'id=110105199003078510',
      'order_no=2026121500018899',
      'bad_id=110105199003078515'
    ].join('\n');

    const res = Core.redact(text);
    assert(res.appliedCount === 2, 'Expected exactly 2 valid PII matches, got ' + res.appliedCount);
    assert(res.maskedText.includes('card={{BANK_CARD_1}}'), 'Valid UnionPay card should be masked');
    assert(res.maskedText.includes('id={{ID_CARD_1}}'), 'Valid CN ID card should be masked');
    assert(res.maskedText.includes('order_no=2026121500018899'), 'Order number must not false-trigger');
    assert(res.maskedText.includes('bad_id=110105199003078515'), 'Invalid checksum ID must not trigger');
  });

  // 9. v1.1 Masking Styles (Partial & Strict Redacted), Diff Segments & Ignored Values
  test('Supports partial & strict redacted modes, diff segments, and ignoredValues whitelist', function () {
    const key = 'sk-proj-' + 'AbCdEfGhIjKlMnOpQrStUvWxYz123456';
    const text = 'KEY=' + key + ' HOST=10.88.1.9';

    const partialRes = Core.redact(text, { maskMode: 'partial' });
    assert(partialRes.maskedText.includes('••••3456'), 'Partial mode failed: ' + partialRes.maskedText);
    assert(
      Object.keys(partialRes.vault.tokenToValue).length === 0,
      'Non-reversible partial mode should not populate reversible vault'
    );

    const strictRes = Core.redact(text, { maskMode: 'redacted' });
    assert(
      strictRes.maskedText === 'KEY=[REDACTED:OPENAI_KEY] HOST=[REDACTED:IPV4]',
      'Strict redacted mode failed: ' + strictRes.maskedText
    );
    assert(strictRes.diffSegments.length === 4, 'Expected 4 diff segments');

    const ignoredRes = Core.redact(text, { ignoredValues: ['10.88.1.9'] });
    assert(
      ignoredRes.maskedText === 'KEY={{OPENAI_KEY_1}} HOST=10.88.1.9',
      'ignoredValues filter failed: ' + ignoredRes.maskedText
    );
  });

  const failed = results.filter(function (r) {
    return !r.ok;
  });

  if (typeof module === 'object' && module.exports) {
    results.forEach(function (r) {
      if (r.ok) {
        console.log('  PASS ', r.name);
      } else {
        console.error('  FAIL ', r.name, '->', r.error);
      }
    });
    console.log('\nSummary: ' + (results.length - failed.length) + '/' + results.length + ' passed.');
    if (failed.length > 0) {
      process.exit(1);
    }
  } else {
    root.MaskPasteTestResults = {
      total: results.length,
      passed: results.length - failed.length,
      failed: failed.length,
      results: results
    };
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
