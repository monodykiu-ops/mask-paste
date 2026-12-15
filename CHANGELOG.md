# Changelog

All notable changes to **MaskPaste** are documented in this file.

## [1.1.0] - 2026-12-15

### Added
- **Expanded Cloud, AI & Collaboration Rules (35+ built-in patterns)**:
  - Cloud & Package Registries: Aliyun AccessKey (`LTAI...`), Tencent Cloud SecretId (`AKID...`), NPM (`npm_...`), PyPI (`pypi-...`), Groq (`gsk_...`), Perplexity (`pplx-...`), Replicate (`r8_...`), Telegram Bot Token.
  - Sub-span Collaboration Webhooks (preserves webhook URL domain while masking secret key): Feishu/Lark, DingTalk, WeCom (企业微信), and Discord Webhooks.
  - IPv6 address detection (automatically skips `::1` and `::`).
- **Mathematical Checksum PII Validators (Zero False Positives)**:
  - **Luhn Mod-10 Bank/Credit Card Validator**: accurately masks 13–19 digit UnionPay/Visa/Mastercard/Amex numbers while ignoring 16-digit order IDs and timestamps.
  - **ISO 7064 MOD 11-2 Chinese 18-Digit Resident ID Validator**: verifies birth date calendar validity and the 18th weighted modulo-11 check digit.
- **Three Semantic Masking Modes**:
  - `🔄 可逆占位符 {{KEY_1}}` (default, stored in volatile in-memory session vault for AI reply restoration).
  - `👁️ 首尾保留打码 sk-pro••••3456` (human-readable partial mask for GitHub Issues & group chats).
  - `🔒 严格合规抹除 [REDACTED:OPENAI_KEY]`.
- **Inline Before/After Diff View & Per-Value Ignore**:
  - Toggle `前后对比 Diff` right inside the Shadow-DOM paste confirmation card and online playground.
  - Click `忽略` on any individual match to add harmless recurring strings to a local ignore list.
- **Seamless AI Chat "Copy code" Button Hook & `Alt+Shift+R` Shortcut**:
  - Automatically detects clicks on webpage `Copy` / `复制` code buttons when active placeholders exist, popping a 1-click clipboard restore prompt; also triggerable anytime via `Alt+Shift+R`.
- **Local File Scrubbing & Team Rule Import/Export**:
  - Import `.env`, `.log`, `.json`, `.yaml` files in the Popup Workbench or Demo Playground for 1-click local file sanitization and download.
  - Export and import custom regex rules & whitelisted domains as `.json`.

### Improved
- **Smart Key-Name Semantics**: eliminated false alarms on LLM and system metadata keys containing `TOKEN` or `PASSWORD` (such as `MAX_TOKENS=128000`, `TOKEN_EXPIRY=3600s`, `PASSWORD_POLICY`, `token_endpoint`).

## [1.0.0] - 2026-12-15

### Added
- Initial Manifest V3 release with local paste interception, Closed Shadow-DOM confirmation modal, `chrome.storage.session` reversible in-memory vault, custom regex rules, and standalone interactive demo playground.
