<div align="center">

<img src="./assets/banner.svg" alt="Antigravity Auto Guard Banner" width="100%"/>

<p>
  <a href="https://github.com/Lumen-Cici/antigravity-auto-guard/actions/workflows/ci.yml"><img src="https://github.com/Lumen-Cici/antigravity-auto-guard/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white" alt="Python 3.9+"/></a>
  <img src="https://img.shields.io/badge/Dependencies-Zero-10B981" alt="Zero Dependencies"/>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-64748B" alt="Cross-Platform"/>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-F59E0B" alt="MIT License"/></a>
  <a href="https://github.com/Lumen-Cici/antigravity-auto-guard/stargazers"><img src="https://img.shields.io/github/stars/Lumen-Cici/antigravity-auto-guard?style=flat&color=38BDF8" alt="GitHub Stars"/></a>
</p>

<p>
  <b>简体中文</b> · <a href="./README_EN.md">English</a> · <a href="./CHANGELOG.md">更新日志</a> · <a href="./CONTRIBUTING.md">参与贡献</a>
</p>

</div>

面向 **Google Antigravity** 的**模式自适应 `PreToolUse` 安全审查钩子**：针对无法开启或不想依赖原生 `Auto` 模式的场景，以 `Request Review` 为底座提供**红 / 黄 / 绿三档分级自动审批**，同时**完整保留 `Turbo` 模式的无感极速体验**。

- 开 **`Request Review`** 时 → **模拟 Auto**：工作区内文件编辑、只读查看、Git 查询、常见编译/测试命令以及纯只读管道/多行安全组合自动放行；写/删/外网/未知操作正常弹窗审批。
- 开 **`Turbo`** 时 → **真正的 Turbo**：黄灯与未知命令直接透传，不再被钩子强行拦截弹窗。

---

## 目录

- [核心原理：为什么不会干扰 Turbo？](#%E6%A0%B8%E5%BF%83%E5%8E%9F%E7%90%86%E4%B8%BA%E4%BB%80%E4%B9%88%E4%B8%8D%E4%BC%9A%E5%B9%B2%E6%89%B0-turbo)
- [特性亮点](#%E7%89%B9%E6%80%A7%E4%BA%AE%E7%82%B9)
- [快速开始](#%E5%BF%AB%E9%80%9F%E5%BC%80%E5%A7%8B)
- [三档严格度预设（`--profile`）](#%E4%B8%89%E6%A1%A3%E4%B8%A5%E6%A0%BC%E5%BA%A6%E9%A2%84%E8%AE%BE--profile)
- [安装后验证（推荐 1 分钟自检）](#%E5%AE%89%E8%A3%85%E5%90%8E%E9%AA%8C%E8%AF%81%E6%8E%A8%E8%8D%90-1-%E5%88%86%E9%92%9F%E8%87%AA%E6%A3%80)
- [内置三档规则与安全拆解机制](#%E5%86%85%E7%BD%AE%E4%B8%89%E6%A1%A3%E8%A7%84%E5%88%99%E4%B8%8E%E5%AE%89%E5%85%A8%E6%8B%86%E8%A7%A3%E6%9C%BA%E5%88%B6)
- [自定义配置（`config.json`）](#%E8%87%AA%E5%AE%9A%E4%B9%89%E9%85%8D%E7%BD%AEconfigjson)
- [CLI 完整命令参考](#cli-%E5%AE%8C%E6%95%B4%E5%91%BD%E4%BB%A4%E5%8F%82%E8%80%83)
- [手动安装（不使用 `install.py`）](#%E6%89%8B%E5%8A%A8%E5%AE%89%E8%A3%85%E4%B8%8D%E4%BD%BF%E7%94%A8-installpy)
- [常见问题与排障（FAQ）](#%E5%B8%B8%E8%A7%81%E9%97%AE%E9%A2%98%E4%B8%8E%E6%8E%92%E9%9A%9Cfaq)
- [运行单元测试](#%E8%BF%90%E8%A1%8C%E5%8D%95%E5%85%83%E6%B5%8B%E8%AF%95)

---

## 核心原理：为什么不会干扰 Turbo？

用 Antigravity 的 `PreToolUse` 钩子自建“伪 Auto”时，最容易踩的坑是把黄灯/未知命令返回为 `"force_ask"` 或 `"ask"`——由于钩子优先级高于模式预设，**切到 `Turbo` 依然会疯狂弹窗**。

本项目精确利用 Antigravity 权限引擎的原生决策语义完成解耦：

| 规则档位 | 钩子返回值 | 在 `Request Review` 下的效果 | 在 `Turbo` 下的效果 |
| :--- | :--- | :--- | :--- |
| **绿灯**（工作区内编辑、只读/Git查询/编译测试、纯只读管道 `\|` 与多行安全组合） | `"auto_approve"` | **自动放行**（跳过弹窗） | **自动放行** |
| **黄灯 & 未知命令**（删/移文件、Git 写操作、包安装、落盘重定向 `>`、子 Shell `$(...)`、`{...}` 脚本块、内联脚本、工作区外路径） | `"allow"`（透传） | **弹窗审批**（交回原生 Request Review） | **直接放行**（交回原生 Turbo） |
| **工作区内敏感文件**（`.env` / `.key` / `.pem` / `id_rsa`） | 默认 `"allow"`（可改 `"force_ask"`） | 遵循系统默认文件权限 | **直接放行** |
| **红灯**（系统目录、注册表、格式化磁盘、`rm -rf /`、`git reset --hard`、钩子自保护） | 默认 `"deny"`（可改 `"allow"`） | **硬拦截** | **硬拦截**（守住底线，与官方 `Deny > Turbo` 一致） |

---

## 特性亮点

- **零第三方依赖**：纯 Python 3.9+ 标准库，单次执行仅数毫秒，不拖慢工具调用。
- **引号感知安全拆解（v1.1+）**：
  - 引号内的 `|`、`;`（例如 `Select-String -Pattern "def a|def b"`）不会误判为 Shell 管道或命令拼接；
  - 多行换行、`;`、`&&` 与纯只读管道（如 `Get-ChildItem | Select-Object | Sort-Object | Format-Table`、`git log | head -n 20`）逐段检查，**全部段均在安全白名单内**才自动放行；
  - 自动剥离不落盘的 `2>$null` / `2>/dev/null` / `2>&1` 错误流重定向，同时严防真实落盘 `>` / `>>`、子 Shell `$(...)`、反引号与 `{...}` 脚本块。
- **三档严格度预设（`--profile`）**：安装时支持 `strict` / `balanced`（默认） / `relaxed` 一键切换，也可随时改 `config.json` 实时生效。
- **跨平台规则**：内置 Windows（PowerShell / CMD / 注册表 / 系统盘路径）与 macOS / Linux（POSIX 系统目录、`dd`、`mkfs`、`curl | sh` 等）安全规则。
- **安全无损安装**：自动合并写入 `~/.gemini/config/hooks.json`（或工作区 `.agents/hooks.json`），修改前自动备份为 `hooks.json.bak.<时间戳>`，不破坏已有其他钩子；若发现冲突的旧 `PreToolUse` 钩子会主动提醒。
- **内置 Dry-Run 模拟器**：随时用 `python install.py check` 演练任意命令或文件路径在 `Request Review` 和 `Turbo` 下的实际判定。
- **Windows UTF-8 兼容 & 日志自动轮转**：强制 stdin/stdout UTF-8，彻底避免 Windows GBK 编码导致的 `protojson` 解析报错；审计日志 `audit.log` 超过 2 MB 自动轮转。

---

## 快速开始

### 环境要求

- Python **3.9+**（Windows / macOS / Linux）
- Google Antigravity（支持 `PreToolUse` 生命周期钩子）

### 1. 克隆仓库并安装

```bash
git clone https://github.com/Lumen-Cici/antigravity-auto-guard.git
cd antigravity-auto-guard

# 全局安装（推荐：默认 balanced 均衡模式，写入 ~/.gemini/config/hooks.json）
python install.py install
```

如需**仅针对单个项目生效**（写入 `<workspace>/.agents/hooks.json`，适合团队共享或单仓试用）：

```bash
python install.py install --scope workspace --workspace /path/to/your/project
```

> 安装前如果想先预览将改动哪些文件，可加 `--dry-run`：
> ```bash
> python install.py install --dry-run
> ```

### 2. 查看当前状态

```bash
python install.py status
```

### 3. 本地模拟演练（Dry-Run）

```bash
# 1) 绿灯单命令 -> Request Review 自动放行 / Turbo 自动放行
python install.py check --cmd "git status"

# 2) 绿灯只读管道 -> Request Review 自动放行 / Turbo 自动放行
python install.py check --cmd "ls -la | grep README | wc -l"

# 3) 黄灯混合/写操作 -> Request Review 弹窗审批 / Turbo 直接放行
python install.py check --cmd "git status; rm temp.txt"
python install.py check --cmd "echo ok > out.txt"

# 4) 红灯高危命令 -> 默认双模式硬拦截（relaxed 模式下透传）
python install.py check --cmd "git reset --hard HEAD~1"

# 5) 文件编辑路径测试
python install.py check --file "./README.md"
python install.py check --file "../outside.txt"
```

### 4. 卸载

```bash
# 从 hooks.json 移除注册（保留 config.json 与 audit.log）
python install.py uninstall

# 彻底移除注册并删除安装目录
python install.py uninstall --purge
```

---

## 三档严格度预设（`--profile`）

| 预设档位 | 安装命令 | 多行/管道拆解 (`allow_safe_chaining`) | 最大连写段数 (`max_chain_segments`) | 红灯策略 (`red_decision`) | 敏感文件 `.env`/密钥 (`sensitive_file_decision`) | 适用人群 |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **`strict`（严格）** | `python install.py install --profile strict --overwrite-config` | `false`（仅放行单条裸命令） | `1` | `"deny"` | `"force_ask"`（含 Turbo） | 安全洁癖 / 生产敏感环境 |
| **`balanced`（均衡，默认）** | `python install.py install --profile balanced --overwrite-config` | `true`（全安全段自动放行） | `12` | `"deny"` | `"allow"` | 大多数日常开发（推荐） |
| **`relaxed`（宽松）** | `python install.py install --profile relaxed --overwrite-config` | `true` | `20` | `"allow"`（Turbo 零拦截） | `"allow"` | 信任环境 / 希望 Turbo 100% 无拦截 |

> 也可以在选定预设的基础上叠加单参数微调，例如 `balanced` 但对 `.env` 强制弹窗：
> ```bash
> python install.py install --profile balanced --sensitive-decision force_ask --overwrite-config
> ```

---

## 安装后验证（推荐 1 分钟自检）

安装完成后**无需重启 Antigravity**，按以下两步即可确认工作正常：

1. **在 `Request Review` 模式下**：
   - 让 Agent 执行 `git status` 或 `Write-Output "ok" | Select-Object -First 1` → 应**免弹窗直接通过**；
   - 让 Agent 执行 `git status; rm test_nonexistent.txt` 或 `echo hi > test.txt` → 应**弹出审批框**。
2. **切到 `Turbo` 模式**：
   - 让 Agent 执行任意带 `python -c`、`rm`、重定向 `>` 等黄灯命令 → 应**直接运行不再弹窗**。
3. **查看审计日志**：
   - 打开 `~/.gemini/antigravity/auto-guard/audit.log`（工作区安装为 `<workspace>/.agents/auto-guard/audit.log`），可逐条看到时间戳、决策结果（`auto_approve` / `allow` / `deny`）、命令摘要与命中原因。

---

## 内置三档规则与安全拆解机制

### 1. 文件编辑工具（`write_file` / `edit_file`）

- **红灯**：系统目录（Windows `C:\Windows` / `Program Files` / `ProgramData` 等；macOS/Linux `/etc` / `/usr` / `/bin` / `/System` / `/Library` 等）、凭据目录（`~/.ssh` / `~/.aws` / `~/.gnupg` / `~/.kube`）以及防篡改保护目录（`hooks.json`、`guard.py`、`config.json`）。
- **敏感文件**：工作区内的 `.env*`、`id_rsa`、`id_ed25519`、`.pem`、`.key`、`.pfx`、`.p12`、`.kdbx`、`.jks`（受 `sensitive_file_decision` 控制）。
- **绿灯**：当前会话 `workspacePaths`、`artifactDirectoryPath`、`cwd` 以及 `extra_safe_write_dirs` 内的普通文件。
- **黄灯（透传 `allow`）**：上述目录以外的任何路径。

### 2. 终端命令工具（`run_command`）

执行顺序严格按 **红灯 → 无害流重定向清理 → 黄灯/越界路径 → 引号感知拆解与逐段绿灯校验** 推进：

- **红灯（默认 `deny`）**：
  - 磁盘/分区/引导破坏：`diskpart`、`format`、`bcdedit`、`mkfs`、`fdisk`、`dd of=/dev/...`
  - 注册表/权限/系统服务/电源：`reg delete/add`、`icacls`、`Set-ExecutionPolicy`、`shutdown`、`reboot`、`sc delete/stop`、`Clear-RecycleBin`
  - 混淆与远程脚本执行：`Invoke-Expression` / `iex`、`powershell -enc`、`curl ... | sh/bash`
  - 毁灭性删除与 Git 强毁：`rm -rf /` / `~` / `..`、`Remove-Item -Recurse` 系统目录、`git push --force`、`git reset --hard`、`git clean -fd`
  - 钩子自保护：通过命令篡改 `hooks.json` 或 `auto-guard` 目录
- **黄灯（透传 `allow`）**：
  - 删除/清空/移动文件（`rm`、`del`、`Remove-Item`、`mv`、`Move-Item` 等）
  - Git 变更与远端操作（`commit`、`push`、`merge`、`rebase`、`reset`、`restore` 等）
  - 包管理器安装/卸载/升级（`pip`、`npm`、`pnpm`、`yarn`、`cargo`、`brew`、`apt`、`winget` 等）
  - 提权与硬件烧录（`sudo`、`openocd`、`st-flash`、`esptool`、`jlink` 等）
  - 内联脚本（`python -c`、`node -e`、`powershell -c`、`bash -c` 等）
  - 越界路径（`..`、`~`、`$env:` / `%VAR%`、UNC 路径、工作区外绝对路径）
  - 引号外的高危 Shell 结构：真实落盘重定向 `>`/`>>`/`<`、命令替换 `$(...)` 与反引号 `` `...` ``（**双引号内同样拦截**）、脚本块 `{ ... }`、子 Shell `(...)`、Here-String `@'...'@`、变量赋值 `$x = ...` 与控制流语句
- **绿灯（`auto_approve`）**：
  - 只读目录与文本查看：`ls`、`dir`、`pwd`、`Get-ChildItem`、`Get-Content`、`cat`、`head`、`tail`、`wc`、`rg`、`grep`、`Select-String`、`findstr`、`tree`、`Get-Date`、`Get-Command`、`echo`、`Write-Output`、`Write-Host` 等
  - 工作区内切换目录：`cd` / `Set-Location`（受全局越界与 `..` 检查保护，适合 `cd subdir && pytest`）
  - 只读 Git 查询：`git status/diff/log/show/rev-parse/describe/branch/tag/ls-files`
  - 工具版本检测：`python --version`、`node -v`、`git --version` 等
  - 常见只读检查、编译与测试：`pytest`、`python -m unittest/ruff/flake8/mypy/py_compile`、`node --check`、`npm/pnpm/yarn/bun test/run build/lint`、`cargo check/test/build/clippy`、`go test/vet/build`、`cmake`/`make`/`ninja`、`xelatex`/`pdflatex`/`latexmk`/`typst compile`/`pandoc`、`arm-none-eabi-*`
- **纯只读管道过滤器白名单（仅跟在 `|` 之后生效）**：
  - PowerShell：`Select-Object`（`select`）、`Sort-Object`（`sort`）、`Format-Table`（`ft`）、`Format-List`（`fl`）、`Format-Wide`（`fw`）、`Measure-Object`（`measure`）、`Group-Object`（`group`）、`Select-String`（`sls`）、`Out-String`、`Out-Null`、`Get-Unique`、`ConvertTo-Json`、`Where-Object`（仅无 `{}` 简写形式）
  - POSIX / 通用：`grep`、`rg`、`findstr`、`head`、`tail`、`wc`、`sort`、`uniq`、`cut`、`tr`、`jq`、`cat`、`nl`、`column`
  - **永不纳入管道白名单**：`ForEach-Object`（`%`）、`xargs`、`Out-File`、`Set-Content`、`tee`、`awk`、`sed`、`sh`/`bash`/`powershell`、`python`/`node`、`Remove-Item`

---

## 自定义配置（`config.json`）

安装后配置文件位于 `~/.gemini/antigravity/auto-guard/config.json`（工作区安装为 `<workspace>/.agents/auto-guard/config.json`），**修改保存后立即生效，无需重启 Antigravity**。也可通过环境变量 `AGY_AUTO_GUARD_CONFIG` 指定自定义配置文件路径。

完整示例（见 [config.example.json](./config.example.json)）：

```json
{
  "green_decision": "auto_approve",
  "defer_decision": "allow",
  "red_decision": "deny",
  "sensitive_file_decision": "allow",
  "self_protect": true,
  "allow_safe_chaining": true,
  "max_chain_segments": 12,
  "extra_safe_write_dirs": [
    "D:/MyProjects/scratch"
  ],
  "extra_forbidden_path_prefixes": [],
  "extra_green_cmd_regexes": [
    "(?i)^just\\s+(test|lint)\\b"
  ],
  "extra_green_pipe_filters": [
    "(?i)^yq\\b"
  ],
  "extra_yellow_cmd_patterns": [
    ["(?i)\\bdocker\\s+(rm|rmi|system\\s+prune)\\b", "Docker cleanup deferred to active mode"]
  ],
  "extra_red_cmd_patterns": [],
  "audit_log": {
    "enabled": true,
    "path": "",
    "max_bytes": 2097152
  }
}
```

### 字段全览

| 字段 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `green_decision` | string | `"auto_approve"` | 绿灯返回值。保持 `"auto_approve"` 以跳过 `Request Review` 弹窗。 |
| `defer_decision` | string | `"allow"` | 黄灯与未知命令返回值。保持 `"allow"` 以实现 `Request Review` 弹窗 + `Turbo` 自动放行。 |
| `red_decision` | string | `"deny"` | 红灯返回值。`"deny"` 双模式硬拦截；改为 `"allow"` 则完全透传给当前模式。 |
| `sensitive_file_decision` | string | `"allow"` | 工作区内 `.env`/`.pem`/`.key` 等敏感文件返回值。改为 `"force_ask"` 则含 Turbo 均弹窗。 |
| `self_protect` | bool | `true` | 防 Agent 篡改保护，阻止工具修改 `hooks.json`、`guard.py`、`config.json`。 |
| `allow_safe_chaining` | bool | `true` | 是否启用引号感知多行/分号/管道安全拆解。设为 `false` 恢复严格单命令模式。 |
| `max_chain_segments` | int | `12` | 允许自动放行的最大连写/管道段数，超过后交回当前模式审批。 |
| `extra_safe_write_dirs` | string[] | `[]` | 额外允许自动写入的目录列表（除当前工作区与 artifact 目录外）。 |
| `extra_forbidden_path_prefixes` | string[] | `[]` | 额外红灯保护路径前缀列表。 |
| `extra_green_cmd_regexes` | string[] | `[]` | 追加绿灯命令正则（仍须通过红灯、黄灯与越界路径检查）。 |
| `extra_green_pipe_filters` | string[] | `[]` | 追加只读管道过滤器正则（跟在 `\|` 后生效）。 |
| `extra_yellow_cmd_patterns` | [regex, reason][] | `[]` | 追加黄灯拦截规则。 |
| `extra_red_cmd_patterns` | [regex, reason][] | `[]` | 追加红灯拦截规则。 |
| `audit_log.enabled` | bool | `true` | 是否写入审计日志。 |
| `audit_log.path` | string | `""` | 日志文件路径，留空默认写到 `guard.py` 同级 `audit.log`。 |
| `audit_log.max_bytes` | int | `2097152` | 单日志文件上限（字节），超过自动轮转为 `.log.1`（设为 `0` 关闭轮转）。 |

---

## CLI 完整命令参考

```bash
# 安装（支持 --scope, --workspace, --profile, --red-decision, --sensitive-decision,
#       --no-self-protect, --overwrite-config, --install-dir, --python, --timeout, --dry-run）
python install.py install [OPTIONS]

# 卸载（支持 --scope, --workspace, --install-dir, --hook-name, --purge）
python install.py uninstall [OPTIONS]

# 查看安装状态、生效配置与日志条数
python install.py status [--scope global|workspace] [--workspace PATH]

# 离线演练任意命令或文件路径（不产生真实副作用）
python install.py check --cmd "<COMMAND>" [--workspace PATH] [--config PATH]
python install.py check --file "<FILE_PATH>" [--file-tool write_file|edit_file] [--workspace PATH] [--config PATH]
```

---

## 手动安装（不使用 `install.py`）

如果你更倾向完全手动配置：

1. 将仓库中的 `guard.py` 与 `config.example.json` 复制到任意固定目录（如 `~/.gemini/antigravity/auto-guard/`），并将后者重命名为 `config.json`。
2. 在 `~/.gemini/config/hooks.json`（或工作区 `.agents/hooks.json`）中加入以下条目（注意将路径替换为你本机的实际 Python 与脚本路径）：

```json
{
  "antigravity-auto-guard": {
    "enabled": true,
    "PreToolUse": [
      {
        "matcher": "run_command|write_file|edit_file",
        "hooks": [
          {
            "type": "command",
            "command": "\"/path/to/python3\" \"/path/to/auto-guard/guard.py\"",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
```

---

## 常见问题与排障（FAQ）

### Q1：开了 `Turbo` 为什么还是弹窗？

检查 `~/.gemini/config/hooks.json` 和当前工作区的 `.agents/hooks.json`：
- 确认里面**没有其他旧版 `PreToolUse` 钩子**（如返回 `ask` / `force_ask` 或使用通配符 `"matcher": "*"` 的旧钩子）；
- 确认 `config.json` 中 `"defer_decision"` 为 `"allow"`，而不是 `"ask"` / `"force_ask"`；
- 如果修改 `.env` / `.key` 时弹窗，检查 `"sensitive_file_decision"` 是否被设为了 `"force_ask"`。

### Q2：为什么无法在脚本里写 `if mode == "turbo"` 来区别对待红灯？

Antigravity 传给 `PreToolUse` 钩子的 `stdin` 仅包含 `conversationId`、`cwd`、`workspacePaths`、`toolCall` 等字段，**不包含当前会话处于 `Request Review` 还是 `Turbo` 模式**。因此唯一原生区分两种模式的方式是返回 `"allow"` 交回系统预设。默认保留红灯 `"deny"` 与 Antigravity 官方 `Deny > Turbo` 的权限优先级一致；如需 Turbo 下 100% 无拦截，使用 `--profile relaxed` 或把 `red_decision` 改为 `"allow"` 即可。

### Q3：修改 `config.json` 或升级脚本时，为什么 Agent 提示被拦截？

这是 `self_protect: true` 的正常防绕过保护——禁止 Agent 通过工具篡改自身安全配置。请在**你自己的终端或编辑器**中修改 `config.json`，或直接运行 `python install.py install`。

### Q4：重新运行 `install.py install` 会覆盖我改过的 `config.json` 吗？

不会。默认保留已有 `config.json`（只更新 `guard.py` 和 `hooks.json` 注册）；仅在显式传入 `--overwrite-config` 时才会重置配置。`hooks.json` 每次修改前都会自动生成 `hooks.json.bak.<时间戳>` 备份，随时可回滚。

### Q5：Windows 上安装了多个 Python 怎么办？

通过 `--python` 指定精确解释器路径即可：

```powershell
python install.py install --python "C:\Path\To\Python312\python.exe"
```

---

## 运行单元测试

```bash
python -m unittest discover -s tests -v
```

---

## 相关项目

- [**Academic Paper Studio**](https://github.com/Lumen-Cici/academic-paper-studio) — Google Antigravity 通用论文与实验报告插件（三线表、去 AI 味扫描、Word/WPS OMML 公式审查、WPS PDF 公式问号无损修复）。

---

## License

[MIT](./LICENSE) — 如果这个工具帮你省下了大量重复点击审批的时间，欢迎点个 ⭐ Star 支持！
