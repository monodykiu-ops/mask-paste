/**
 * MaskPaste Core Unit Test Suite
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

  // 1. API Keys Detection (prefixes joined at runtime so GitHub Push Protection
  // does not flag unit-test fixtures as real leaked credentials)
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

    // Verify lossless restore
    const restored = Core.restore(res.maskedText, res.vault);
    assert(restored.restoredText === sample, 'Restored text must equal original sample');
    assert(restored.restoredCount === 5, 'Should restore all 5 tokens');
  });

  // 2. Targeted Sub-span Redaction (DB URLs, Bearer headers, .env, JSON)
  test('Preserves surrounding syntax when masking DB passwords, Bearer tokens, and .env secrets', function () {
    const sample = [
      'DATABASE_URL=postgres://admin_user:S3cr3tP@ssw0rd99@10.20.30.40:5432/orders',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.SignHash1234567890',
      'APP_MASTER_SECRET="MySuperSecretKey998877"',
      '{"client_secret": "9f8e7d6c5b4a3210fedcba"}'
    ].join('\n');

    const res = Core.redact(sample);
    // DB URL structure & username must remain visible to AI!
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

  // 4. False-Positive Filtering (loopback IPs, versions, dummy values, example emails)
  test('Ignores loopback IPs, semver versions, example.com emails, and dummy env placeholders', function () {
    const benign = [
      'Listening on http://127.0.0.1:3000 and 0.0.0.0:8080',
      'Upgraded package to v1.2.3.4 (version 2.4.6.8)',
      'Contact user@example.com or git@github.com',
      'API_KEY=your_api_key_here',
      'DB_PASSWORD=changeme',
      'SECRET_TOKEN=${ENV_TOKEN}'
    ].join('\n');

    const matches = Core.scan(benign);
    assert(matches.length === 0, 'Expected 0 false positives, got ' + JSON.stringify(matches));
  });

  // 5. Partial Checkbox Selection Stability
  test('Unchecking first occurrence keeps distinct preview tokens and only vaults selected items', function () {
    const sample = 'nodeA=10.0.1.11 nodeB=10.0.1.22';
    const matches = Core.scan(sample);
    assert(matches.length === 2, 'Expected 2 IP matches');

    // Only select index 1 (second IP)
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

  // Report output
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
