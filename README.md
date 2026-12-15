<div align="center">
  <img src="icons/logo.svg" width="84" height="84" alt="MaskPaste Logo" />
  <h1>MaskPaste</h1>
  <p><strong>AI &amp; Web 粘贴敏感信息自动脱敏与可逆还原浏览器插件</strong></p>
  <p>
    零外部依赖 · 零网络请求 · Manifest V3 · 仅内存级会话映射 · 支持一键无损还原 AI 回复中的占位符
  </p>
  <p>
    <img src="https://img.shields.io/badge/Manifest-V3-10b981?style=flat-square" alt="Manifest V3" />
    <img src="https://img.shields.io/badge/Dependencies-Zero-059669?style=flat-square" alt="Zero Dependencies" />
    <img src="https://img.shields.io/badge/Privacy-100%25%20Local-0f172a?style=flat-square" alt="100% Local" />
    <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" />
  </p>
</div>

---

## 为什么需要 MaskPaste？

日常使用 **ChatGPT、Claude、DeepSeek、Gemini、GitHub Issues、Slack 或 Notion** 排查问题时，我们经常直接 `Ctrl+V` 粘贴 `.env` 文件、数据库连接串、`curl` 请求或线上日志：

1. **手动删改太繁琐**：一不小心就会把 `sk-...`、`ghp_...`、数据库密码、JWT 或内网 IP 泄露给第三方云端。
2. **传统打码不可逆**：如果你手动把密码和 IP 全改成 `xxx`，AI 给出的修复脚本里也全是 `xxx`，复制回来还要逐个手动改回去，甚至破坏了多节点 IP 之间的对应关系。

**MaskPaste** 在浏览器本地毫秒级拦截包含敏感凭证的粘贴操作，提供**结构保留 + 一致性可逆脱敏**：

```text
# 粘贴前（原始剪贴板）：
DATABASE_URL=postgres://order_admin:Kp9#mV2$xL8qR@10.24.88.19:5432/orders_prod
OPENAI_API_KEY=sk-proj-8f9a2b3c4d5e6f7g8h9i0j1k2l3m4n5o6p7q8r9s

# MaskPaste 脱敏粘贴到 AI 对话框（保留协议、用户名与语法结构）：
DATABASE_URL=postgres://order_admin:{{DB_PASS_1}}@{{IPV4_1}}:5432/orders_prod
OPENAI_API_KEY={{OPENAI_KEY_1}}
```

当 AI 基于 `{{DB_PASS_1}}` 和 `{{IPV4_1}}` 生成好新的配置文件后，你只需复制 AI 的代码并点击 **「一键还原到剪贴板」**（或开启 `Ctrl+C 自动还原`），所有占位符即可瞬间无损还原为真实值！

![MaskPaste Interactive Playground](docs/demo-preview.png)

---

## 核心特性

- **20+ 类高置信度内置规则（支持子串级精准替换）**
  - **API 密钥与云凭证**：OpenAI (`sk-` / `sk-proj-`)、Anthropic (`sk-ant-`)、GitHub (`ghp_` / `github_pat_`)、GitLab (`glpat-`)、HuggingFace (`hf_`)、AWS (`AKIA` / `ASIA`)、Google (`AIza`)、Stripe (`sk_live_`)、Slack (`xoxb-`) 等。
  - **私钥、数据库与认证头**：PEM 私钥块、JWT 令牌、`Authorization: Bearer / Basic`、数据库连接密码（支持 `postgres://`、`mysql://`、`mongodb+srv://`、`redis://`、`amqp://` 等，哪怕密码中含 `@` 也能精准提取）、命令行 `--password` 参数、`.env` 与 JSON/YAML 敏感键值。
  - **网络与个人信息**：服务器公网/内网 IPv4、真实邮箱、11 位手机号码。
- **智能假阳性过滤**
  - 自动忽略 `127.0.0.1`、`0.0.0.0`、`v1.2.3.4` 版本号、`user@example.com`、`git@github.com`、`${ENV_VAR}` 变量引用以及 `your_api_key_here` / `changeme` 等文档示例值，写普通代码零打扰。
- **同一会话一致性映射**
  - 同一段日志或同一轮多轮对话中，相同的 IP 或密钥始终映射为同一个 `{{IPV4_1}}`，让大模型准确理解多节点拓扑与主从关系。
- **严谨的安全与隐私架构**
  - **零联网权限**：无后台服务器，无统计上报，无需编译打包，全部源码肉眼可审计。
  - **仅内存级保险箱（`chrome.storage.session`）**：占位符映射仅驻留在浏览器会话内存中（**绝不写入磁盘**，且设置 `TRUSTED_CONTEXTS` 隔离网页脚本访问），关闭浏览器即自动销毁。
  - **Closed Shadow-DOM 隔离弹窗**：网页端确认卡片采用 `attachShadow({ mode: 'closed' })`，宿主网页脚本无法读取脱敏预览内容，也不受宿主 CSS 污染。
- **高度可定制**
  - 支持单项勾选/取消、快捷键操作（`Enter` 脱敏粘贴 / `Shift+Enter` 原样粘贴 / `Esc` 取消）、站点信任白名单、自定义正则表达式规则，以及弹窗内置的「快捷脱敏/还原工作台」。

---

## 快速体验与安装

### 方式一：免安装在线/本地实验室预览

直接用浏览器打开仓库中的 [`demo/index.html`](demo/index.html)（若开启 GitHub Pages，可直接访问 `https://monodykiu-ops.github.io/mask-paste/demo/`），无需安装扩展即可体验完整的脱敏与 AI 回复还原闭环。

### 方式二：30 秒安装到 Chrome / Edge / Brave / Arc

本项目采用**零构建（Zero-Build）**设计，无需 `npm install` 即可直接加载：

1. 克隆或下载本仓库到本地（或从 Releases 下载解压）：
   ```bash
   git clone https://github.com/monodykiu-ops/mask-paste.git
   ```
2. 打开浏览器的扩展管理页面：
   - Chrome：`chrome://extensions/`
   - Edge：`edge://extensions/`
   - Brave：`brave://extensions/`
3. 开启右上角的 **「开发者模式 (Developer mode)」**。
4. 点击左上角 **「加载已解压的扩展程序 (Load unpacked)」**，选择本项目根目录（包含 `manifest.json` 的文件夹）即可立即生效！

---

## 使用指南

1. **网页粘贴自动守护**：在任意网页输入框（支持 `<textarea>`、`<input>` 以及 ChatGPT / Claude / Notion 等复杂 `contenteditable` 富文本编辑器）按下 `Ctrl+V / Cmd+V`：
   - 若不包含敏感信息：完全静默放行，零延迟。
   - 若检测到敏感信息：自动弹出防护卡片，按 `Enter` 即可脱敏粘贴，按 `Shift+Enter` 原样粘贴。
2. **还原 AI 回复中的占位符**：
   - **选中复制触发**：在网页上选中带有 `{{TOKEN_N}}` 的代码并按 `Ctrl+C`，右下角会浮现 **「一键还原到剪贴板」** 提示（也可在插件设置中开启 **「Ctrl+C 自动还原占位符」**）。
   - **代码块复制按钮触发**：若点击了网页自带的 `Copy code` 按钮，点击浏览器右上角 **MaskPaste 图标 →「一键还原剪贴板」** 即可将剪贴板中的占位符原地替换为真实密钥。

---

## 项目结构

```text
mask-paste/
├── manifest.json                  # Chrome / Edge Manifest V3 扩展配置
├── src/
│   ├── core/
│   │   └── redactor.js            # 零依赖核心扫描、假阳性过滤与可逆脱敏引擎（UMD 通用）
│   ├── background/
│   │   └── service-worker.js      # 会话内存保险箱（chrome.storage.session）与徽章状态管理
│   ├── content/
│   │   └── content.js             # 网页粘贴捕获、Closed Shadow-DOM 确认框与现代编辑器注入适配
│   └── popup/
│       ├── popup.html             # 扩展管理弹窗界面（守卫设置 / 保险箱工作台 / 自定义正则）
│       ├── popup.css              # 弹窗深色主题样式
│       └── popup.js               # 弹窗交互控制器
├── demo/
│   └── index.html                 # 免安装独立交互式演示页面（支持直接部署至 GitHub Pages）
├── icons/                         # 扩展矢量 Logo 与 16/32/48/128 PNG 图标
├── scripts/
│   ├── generate_icons.py          # 纯 Python 标准库 4x 超采样高清图标生成脚本
│   └── package_release.py         # Manifest V3 完整性校验与 Release ZIP 打包脚本
├── tests/
│   ├── test_redactor.js           # 核心引擎自动化单元测试（兼容 Node.js 与浏览器）
│   └── test-runner.html           # 浏览器端测试与 V8 全量语法校验运行器
└── .github/workflows/ci.yml       # GitHub Actions 持续集成测试与自动构建扩展包
```

---

## 开发与测试

```bash
# 运行核心脱敏与还原单元测试（需 Node.js）
node tests/test_redactor.js

# 重新生成全尺寸 PNG 图标（仅需 Python 3 标准库，无第三方依赖）
python scripts/generate_icons.py

# 校验 Manifest V3 并打包可发布的扩展压缩包到 dist/
python scripts/package_release.py
```

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源，欢迎自由使用、Fork 与提交 PR 贡献更多规则！
