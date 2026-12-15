<div align="center">
  <img src="icons/logo.svg" width="84" height="84" alt="MaskPaste Logo" />
  <h1>MaskPaste <code>v1.1</code></h1>
  <p><strong>AI &amp; Web 粘贴敏感信息自动脱敏与可逆还原浏览器插件</strong></p>
  <p>
    35+ 高精度规则 · Luhn/身份证数学校验 · 三种脱敏风格 · Diff 对比 · 零依赖 · 100% 本地内存运行
  </p>
  <p>
    <img src="https://img.shields.io/badge/Version-v1.1.0-10b981?style=flat-square" alt="v1.1.0" />
    <img src="https://img.shields.io/badge/Manifest-V3-059669?style=flat-square" alt="Manifest V3" />
    <img src="https://img.shields.io/badge/Dependencies-Zero-047857?style=flat-square" alt="Zero Dependencies" />
    <img src="https://img.shields.io/badge/Privacy-100%25%20Local-0f172a?style=flat-square" alt="100% Local" />
    <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" />
  </p>
</div>

---

## 为什么需要 MaskPaste？

日常使用 **ChatGPT、Claude、DeepSeek、Gemini、GitHub Issues、飞书/钉钉或 Notion** 排查问题时，我们经常直接 `Ctrl+V` 粘贴 `.env` 配置、数据库连接串、`curl` 请求或线上日志：

1. **手动删改太繁琐**：一不小心就会把 `sk-...`、`LTAI...`、飞书/钉钉 Webhook、数据库密码、JWT 或内网 IP 粘贴到第三方云端。
2. **传统打码不可逆**：如果手动改成 `xxx`，AI 给出的修复脚本里也全是 `xxx`，复制回来还要逐个手动改回去，且破坏了多节点 IP 的拓扑关联。

**MaskPaste** 在浏览器本地毫秒级拦截包含敏感凭证的粘贴操作，提供**语法结构保留 + 一致性可逆脱敏 + 一键无损还原**：

```text
# 粘贴前（原始剪贴板，注意 MAX_TOKENS 等普通参数智能免打扰）：
MAX_TOKENS=128000
DATABASE_URL=postgres://order_admin:Kp9#mV2@xL8qR@10.24.88.19:5432/orders_prod
FEISHU_HOOK=https://open.feishu.cn/open-apis/bot/v2/hook/9f8e7d6c-5b4a-3210-fedc-ba9876543210

# MaskPaste 脱敏粘贴到 AI 对话框（保留协议、域名与配置键名）：
MAX_TOKENS=128000
DATABASE_URL=postgres://order_admin:{{DB_PASS_1}}@{{IPV4_1}}:5432/orders_prod
FEISHU_HOOK=https://open.feishu.cn/open-apis/bot/v2/hook/{{FEISHU_HOOK_1}}
```

![MaskPaste v1.1 Diff & Playground](docs/demo-preview.png)

---

## v1.1 全新升级亮点

- **35+ 类全球与国内云生态规则（子串级精准脱敏）**
  - **AI 与开发者凭证**：OpenAI (`sk-` / `sk-proj-`)、Anthropic (`sk-ant-`)、Groq (`gsk_`)、Perplexity (`pplx-`)、Replicate (`r8_`)、HuggingFace (`hf_`)、GitHub (`ghp_` / `github_pat_`)、GitLab (`glpat-`)、NPM (`npm_`)、PyPI (`pypi-`)。
  - **云厂商与协作机器人**：AWS (`AKIA`/`ASIA`)、**阿里云 (`LTAI`)**、**腾讯云 (`AKID`)**、Google (`AIza`)、Stripe (`sk_live_`)、Slack、Telegram Bot，以及**飞书/Lark、钉钉、企业微信、Discord Webhook URL 密钥子串提取**。
  - **私钥、数据库与配置**：PEM 私钥、JWT、Bearer/Basic Auth、数据库连接串密码（兼容含 `@` 特殊字符的复杂密码）、命令行 `--password`、`.env` 与 JSON/YAML 敏感键值。
- **数学级校验位验证 + 智能参数语义防误报**
  - **银行卡 Luhn Mod-10 校验**：精准识别银联/Visa/Mastercard 等卡号，绝不误判 16 位普通业务订单号。
  - **18 位身份证 ISO 7064 MOD 11-2 校验**：校验合法出生日期与第 18 位加权校验码，绝不误判雪花算法 ID。
  - **参数键名语义识别**：自动排除 `MAX_TOKENS=128000`、`TOKEN_EXPIRY=3600s`、`PASSWORD_POLICY`、`token_endpoint` 等非密钥配置项。
- **三种脱敏风格 & 前后对比 Diff 视图**
  - 支持在网页拦截弹窗中实时切换：`🔄 可逆占位符 {{KEY_1}}`（适合发给 AI 后还原）、`👁️ 首尾保留 sk-pro••••3456`（适合发 GitHub Issue / 群聊）、`🔒 严格抹除 [REDACTED:KEY]`，并支持一键切换**红绿前后对比 Diff 视图**与**单条永久忽略**。
- **AI 网页「复制代码」按钮自动联动 & `Alt+Shift+R` 快捷还原**
  - 点击 ChatGPT / Claude / DeepSeek 代码块右上角的 `Copy` 按钮或按 `Alt+Shift+R` 时，若存在脱敏占位符，右下角自动弹出**「一键还原剪贴板」**浮窗。
- **本地配置文件批量脱敏 & 团队规则导入导出**
  - 弹窗工作台支持直接导入 `.env`、`.log`、`.json`、`.yaml` 文件本地一键脱敏并下载，同时支持将自定义正则规则与白名单导出/导入为 JSON 供团队共享。

---

## 在线体验与安装

### 方式一：免安装在线交互实验室

直接访问：**https://monodykiu-ops.github.io/mask-paste/demo/** （或双击本地 [`demo/index.html`](demo/index.html)），即可在线体验三种脱敏模式、Diff 对比视图、本地文件脱敏与 AI 回复无损还原。

### 方式二：30 秒安装到 Chrome / Edge / Brave / Arc

1. 从 [Releases](https://github.com/monodykiu-ops/mask-paste/releases) 下载最新的 `mask-paste-v1.1.0.zip` 并解压（或 `git clone https://github.com/monodykiu-ops/mask-paste.git`）。
2. 打开浏览器扩展管理页：`chrome://extensions/` 或 `edge://extensions/`。
3. 开启右上角 **「开发者模式 (Developer mode)」**。
4. 点击左上角 **「加载已解压的扩展程序 (Load unpacked)」**，选择包含 `manifest.json` 的根目录即可。

---

## 安全与隐私承诺

- **零联网权限**：`manifest.json` 不申请任何网络请求权限，无后台服务器，无遥测上报，纯原生 JS 源码可直接审计。
- **仅内存级保险箱（`chrome.storage.session`）**：可逆映射仅保存在浏览器会话内存中（`TRUSTED_CONTEXTS` 隔离网页脚本），**绝不写入磁盘**，关闭浏览器即彻底销毁。
- **Closed Shadow-DOM 隔离渲染**：网页端确认卡片使用 `attachShadow({ mode: 'closed' })`，宿主网页脚本无法窥探脱敏前的原文预览。

---

## 开发与测试

```bash
# 运行全部核心规则、数学校验与还原单元测试
node tests/test_redactor.js

# 校验 Manifest V3 并打包扩展发布包到 dist/
python scripts/package_release.py
```

详细版本变更记录请查阅 [CHANGELOG.md](CHANGELOG.md)。本项目基于 [MIT License](LICENSE) 开源。
