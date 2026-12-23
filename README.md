# WorkBuddy + Trae + Qoder 每日自动签到

单文件 Python 脚本（零第三方依赖）＋ GitHub Actions 定时任务：完成 **WorkBuddy 签到 / 猫猫旅行**、**Trae 签到** 和 **Qoder 中国版每日签到**。三个模块彼此隔离，任一模块异常不影响其余模块。

## 功能

| 模块 | 说明 |
| --- | --- |
| WorkBuddy | 先查状态，未签才领；领取后回查连签天数与累计积分 |
| WorkBuddy 猫猫 | 先领已到家的礼物，再视名额派出；旅行中或名额用完不派出 |
| Trae | 查状态 → 未签才领 → 同设备号回查确认；9074 限流记冷却，下一轮补签 |
| Qoder | PAT 换短期任务令牌，只领每日签到 Credits，支持本地与云端；未配置 PAT 自动跳过 |
| 汇总 | Step Summary 表格、可选失败 Webhook；Qoder 配置后追加一行；Token / PAT 临期提醒 |

## 本地运行

要求 Python 3.10+（CI 验证 3.10 / 3.11 / 3.13）。本地自动读取登录态时，WorkBuddy / Trae 需至少登录过一次对应客户端；Qoder 只需要 PAT。

```bash
python checkin.py
```

脚本会在内存中解密 WorkBuddy / Trae 本机登录态，不写明文 token 文件。未配置 `QODER_PAT` 时输出：

```text
总结论：WorkBuddy 成功 ｜ Trae 成功
```

### 本地运行 Qoder

在当前终端临时设置 `QODER_PAT` 即可运行，不需要启动或登录 Qoder 客户端：

```powershell
# PowerShell
$env:QODER_PAT="pt-你的令牌"
python checkin.py
Remove-Item Env:QODER_PAT
```

```bash
# Git Bash / Linux / macOS
QODER_PAT="pt-你的令牌" python checkin.py
```

- 脚本只读当前进程的 `QODER_PAT`（可选 `QODER_REGION`、`QODER_PAT_EXPIRES_AT`），不读 `.env`、不写本地文件、不扫描客户端登录态；终端历史仍可能记录输入值，请勿在公共电脑上这样使用。
- **北京时间 10:00 前不发送任何 Qoder 请求**：每日奖励实例 10:00 才刷新，早于此时只返回 `未开放`，请在 10:05 后重跑。
- 只做只读状态检查：`python checkin.py --status`（配置 Qoder 时也会查询 Qoder，不领取；10:00 前同样零请求）。

Qoder PAT 在 [Qoder 中国版控制台](https://qoder.cn/account/integrations)（Account → Integrations / 个人设置 → 服务集成）创建，名称如 `qoder-checkin-ci`，`pt-` 开头，只完整显示一次。不要填 Access Token、Refresh Token、Cookie 或账号密码。

## 命令行

| 用法 | 说明 |
| --- | --- |
| `python checkin.py` | 跑全部已配置平台（本地环境变量或云端 Secret） |
| `python checkin.py --status` | 全链路只读：不领取、不派出、不签到，不写 Trae 状态文件 |
| `python checkin.py --print-token` | 本机解密并打印 WorkBuddy token（云端拒绝；不写文件） |
| `python checkin.py --print-token trae` | 打印本机 Trae `accessToken` 与到期时间（不续期、不写文件） |
| `python checkin.py --no-depart` | WorkBuddy 只签到，本次不派猫猫（等同 `WORKBUDDY_NO_DEPART=1`） |
| `python checkin.py --force` | Trae 强制重新查询，忽略当日状态文件 |
| `python checkin.py --doctor` | 离线自检：凭据、运行时、登录态、环境变量；不联网、不打印 token / PAT |
| `python checkin.py -h` | 显示帮助，不触发请求 |

- Qoder 中性状态退出码为 `0`，Summary 显示“部分完成（Qoder 未领取）”；鉴权失败、协议变化或明确领取错误返回 `1`。

## 部署到 GitHub Actions

使用私有仓库。

### Secrets

Settings → Secrets and variables → Actions → New repository secret：

| Secret | 必填 | 说明 |
| --- | --- | --- |
| `WORKBUDDY_ACCESS_TOKEN` | 是 | `python checkin.py --print-token` 获取 |
| `WORKBUDDY_UID` / `WORKBUDDY_DOMAIN` | 建议 | 本机 auth 的 `account.uid` / `www.workbuddy.cn` |
| `TRAE_ACCESS_TOKEN` | 是 | `python checkin.py --print-token trae` 获取；过期后手动更新 |
| `TRAE_DEVICE_ID` | 是 | 客户端真实设备号，12~20 位数字 |
| `QODER_PAT` | 是  | Qoder 中国版 PAT；不配置则跳过 Qoder |
| `NOTIFY_WEBHOOK` | 否 | 失败通知地址，POST JSON `{"text": "..."}` |

**Trae 设备号**：打开 `storage.json`（Windows：`%APPDATA%\Trae CN\User\globalStorage\storage.json`；macOS：`~/Library/Application Support/Trae CN/User/globalStorage/storage.json`），找键名 `iCubeAuthInfo://icube-dc:<数字>` 中的数字。必须是客户端注册过的真实设备号，换电脑登录后会变，日志中打码后的值不能填。


### Variables

Settings → Secrets and variables → Actions → Variables：

| Variable | 默认 | 说明 |
| --- | --- | --- |
| `TRAE_DEVICE_TYPE` / `TRAE_OS_VERSION` | `Windows` / `10.0.19045` | Trae 设备头 |
| `QODER_REGION` | `cn` | 目前仅支持 `cn`；`global` 未启用，设置后不发请求直接报错 |
| `QODER_PAT_EXPIRES_AT` | 未设置 | PAT 到期日 `YYYY-MM-DD`，仅作临期提醒；不填也能运行 |
| `TOKEN_WARN_DAYS` | `7` | Token / PAT 临期提醒阈值（天） |
| `NOTIFY_ALWAYS` | 未设置 | 设为 `1` 时每次运行都推送通知 |

通知默认仅在整体失败时发送；Qoder 中性结果不算失败。通知只包含状态与脱敏说明，推送失败不影响签到。

### 定时与验收

工作流默认北京时间 **09:17 / 10:07 / 12:43 / 20:29** 四个错峰时段：

- 09:17 在 Qoder 10:00 窗口前，Qoder 零请求并记 `未开放`；
- 10:07 是 Qoder 开窗后的主执行；12:43、20:29 为补签备份；
- 多 cron 通过 `concurrency` 串行；`actions/cache` **只缓存 Trae 状态文件**，Qoder 无状态；
- `timeout-minutes: 10`；Qoder 不在进程内长时间轮询，未完成交给下一轮 cron；
- 仓库连续 60 天无提交可能被禁用 schedule，手动 Run workflow 可恢复。

验收：Actions 选 **WorkBuddy + Trae + Qoder Daily Checkin** → Run workflow。确认日志出现“PAT 已换取短期任务令牌（仅内存，不保存）”，Summary / 通知无 PAT 或任务令牌。首次领取需显示 `签到成功` 或 `今日已领`；无法确认到账只显示 `待确认`，不能当成功。

## Qoder 说明

当前只支持中国版单账号，接口为非官方活动接口。请求链：

```text
QODER_PAT
  → POST /api/v1/jobToken/exchange            换取短期任务令牌（仅内存）
  → GET  /sash/api/v1/me/campaigns            筛选每日签到 Credits
  → POST /sash/api/v1/me/campaigns/{id}/claim 空请求体；服务端幂等
  → 额度回读 /api/v2/quota/usage（或同活动回查）确认到账
  → 丢弃任务令牌，不写任何 Qoder 文件或缓存
```

- 固定访问 `https://openapi.qoder.com.cn`，拒绝重定向，不打印请求 / 响应体，错误信息二次脱敏；换取响应里的刷新令牌字段直接忽略。
- 只领每日签到 Credits：排除限定模型范围、Sonus / SOTA、Pro 升级、非 Credits 活动；活动清单缺 `campaignId` 或 ID 重复时整表拒绝，不自动领取未知权益。
- 同时有 `CLAIMABLE` 和 `CLAIMED` 每日活动时优先可领行。**每日活动的 `campaignId` 可能跨日复用**：活跃的 `CLAIMED` 行不直接判今日已领，而是重发一次幂等 claim——`replayed=true` 才是今日已领；`replayed=false` 的新领取需额度增加确认，回读不可用或未增加记 `待确认`，下一轮再确认。`--status` 只读模式不会重发 claim，对活跃 `CLAIMED` 行只报 `待确认`。
- 普通 `CLAIMABLE` 领取成功后优先用额度回读确认；回读不可用时回查同一活动为 `CLAIMED`。领取响应为网络异常 / 429 / 5xx 时先回查，不能区分则记 `待确认`。
- 401 / 403（非额度类）或会话失效码会用 PAT 重换任务令牌并重试一次；额度类 403（code `110` / `112`、`pricingUrl`）不重换。只带最小鉴权头与 `Cosy-ClientType: 10`，不伪造设备身份。

| Qoder 状态 | 含义 |
| --- | --- |
| `签到成功` | 新领取并确认到账（额度增加，或可领行的同活动回查为 `CLAIMED`） |
| `今日已领` | 幂等 claim 重放 / 服务端确认今日已领 |
| `未开放` | 北京时间 10:00 前零请求，或每日活动尚未开始 |
| `暂无可领` | 未发现每日签到活动，或活动已结束 / 当前不可领 |
| `待确认` | 多个候选、领取结果未知、旧 `CLAIMED` 复核后额度未增或不可用 |
| `今日可领` | `--status` 只读查到可领，未领取 |
| `名额已发完` / `同人已领` | 今日名额用完，或同一身份下其他账号已领；不重试 |
| `未满足条件` / `风控受限` | 任务未完成或服务端风控拒绝；不代办、不绕过 |
| `鉴权失败` / `运行失败` | PAT 无效、区域不匹配、协议变化、明确领取错误或网络重试耗尽 |

## 凭证与续期

| 产品 | 凭据来源 | 寿命 / 续期 |
| --- | --- | --- |
| WorkBuddy | 本地登录态或 `WORKBUDDY_ACCESS_TOKEN` | 约 28 天；无自动续期，过期重新 `--print-token` |
| Trae | 本地 `storage.json` 或 `TRAE_ACCESS_TOKEN` / `TRAE_DEVICE_ID` | 约 14 天；refreshToken 是轮换链，脚本不续期，交给客户端换新 |
| Qoder | 本地环境变量或云端 Secret `QODER_PAT` | 有效期创建 PAT 时自选，脚本不刷新；过期或撤销后在控制台新建并更新 |

- Qoder PAT 是不透明令牌，无法解析到期日。可填 `QODER_PAT_EXPIRES_AT` 获得临期提醒；不填则到鉴权失败时才会发现。重创建 PAT 后记得同步更新。
- WorkBuddy / Trae 每次运行会解析 JWT 的 `exp`，日志打印剩余天数；临期或过期会在 Actions 中亮黄条 / 红条。
- 脚本在任何环境都不写明文 token 文件，也不保存 Qoder 刷新令牌或任务令牌；短期任务令牌随进程结束丢弃。

## 工作原理

- **WorkBuddy**：凭据文件里是 AES-256-GCM 加密信封。脚本用 `ELECTRON_RUN_AS_NODE=1` 启动客户端自带运行时，子进程只继承最小系统环境变量，不拿到 `TRAE_*` / `WORKBUDDY_*` / `QODER_*`；解密经 stdin/stdout 管道，只留在内存。旧版本布局与旧凭据路径有回退和 `versions/` 最高版本选择。
- **Trae**：`storage.json` 中 `iCubeAuthInfo://icube.cloudide` 是 AES-128-CBC 信封，脚本只取 `token` / `userId` 和设备号；不读设备私钥、不调用续期。当天结果与冷却写入 `.trae_checkin_state.json`（仅 uid、状态、时间，不含 token），CI 用缓存跨轮传递。
- **Qoder**：不写状态或缓存，只依赖服务端幂等；`.gitignore` 中的 Qoder 规则（`qoder_pat.txt`、`qoder_tokens.json`、`qoder_machine_id`、`.qoder-cache/`、`qoder_umid/`）只用于防止其他工具或遗留文件误提交，脚本不会生成它们。

## 环境变量

| 变量 | 作用 |
| --- | --- |
| `WORKBUDDY_ACCESS_TOKEN` / `WORKBUDDY_UID` / `WORKBUDDY_ACCOUNT_NAME` / `WORKBUDDY_DOMAIN` / `WORKBUDDY_ENTERPRISE_ID` | WorkBuddy 凭据与账号信息 |
| `WORKBUDDY_ENDPOINT` / `WORKBUDDY_AUTH_FILE` / `WORKBUDDY_EXE` / `WORKBUDDY_NO_DEPART` | WorkBuddy 端点、凭据文件、客户端路径、不派猫猫 |
| `TRAE_ACCESS_TOKEN` / `TRAE_UID` / `TRAE_NAME` / `TRAE_DEVICE_ID` | Trae 凭据、显示名、真实设备号 |
| `TRAE_DEVICE_TYPE` / `TRAE_OS_VERSION` / `TRAE_STORAGE_PATH` | Trae 设备头和登录态路径覆盖 |
| `TRAE_COOLDOWN_MIN` / `TRAE_USE_PROXY` | Trae 冷却分钟数（默认 30）、是否跟随系统代理 |
| `QODER_PAT` | Qoder PAT（`pt-` 开头）；本地环境变量或云端 Secret |
| `QODER_REGION` | Qoder 区域，默认 `cn`，目前仅支持 `cn` |
| `QODER_PAT_EXPIRES_AT` | 可选，PAT 到期日 `YYYY-MM-DD` |
| `TOKEN_WARN_DAYS` | 临期提醒阈值，默认 7 天 |
| `NOTIFY_WEBHOOK` / `NOTIFY_ALWAYS` | 通知地址 / 设为 `1` 每次推送 |
| `TRAE_REFRESH_TOKEN` | 已废弃，仅用于提示“配了但没用” |

Qoder 不使用 `QODER_ACCESS_TOKEN`、`QODER_REFRESH_TOKEN`、`QODER_COOKIE`，也不接受自定义 API 域名。WorkBuddy 跟随系统代理；Trae 默认直连、`TRAE_USE_PROXY=1` 才走代理；Qoder 遵循 runner / 当前环境代理但只访问官方主机且拒绝重定向。

## 排错

| 现象 | 处理 |
| --- | --- |
| `未配置 QODER_PAT` | 本地在当前终端设置 `QODER_PAT`；云端检查 Secret |
| Qoder 一直 `未开放` | 北京时间 10:00 前零请求属正常；窗口后仍无活动看是否为账号 / 活动侧未下发 |
| `QODER_REGION 当前仅支持 cn` | 删除该变量或设为 `cn`；国际版尚未启用 |
| `QODER_PAT 应以 pt- 开头` | 填的是 PAT 而不是 Access / Refresh Token |
| Qoder `鉴权失败` | 重新创建 PAT 更新环境变量或 Secret，并确认区域为 `cn` |
| Qoder `暂无可领` / `待确认` | 中性结果，不算失败；待确认由下一轮幂等回查，不要重复手动点 |
| Qoder `同人已领` / `名额已发完` / `风控受限` / `未满足条件` | 未领取，不重试 / 不代办 / 不伪造设备身份 |
| Qoder 响应格式无法识别 / 重定向被拒 / 非官方主机 | 上游变化或异常重定向，脚本已停止操作，等待更新脚本 |
| Trae `缺少设备号` | 从 `storage.json` 取真实设备号填 `TRAE_DEVICE_ID` |
| Trae `待补签 code=9074` | 服务端限流，脚本已记冷却，下一轮自动补签 |
| Trae `鉴权失败` / `凭证失效` | 打开客户端换新后运行 `--print-token trae` 更新 Secret |
| WorkBuddy `认证被拒（HTTP 401）` | 运行 `python checkin.py --print-token` 更新 Secret |
| WorkBuddy 找不到客户端 / 解密失败 | 先 `--doctor`；必要时设 `WORKBUDDY_EXE`，新布局在 `versions/<版本>/WorkBuddy-app.exe` |
| Trae 超时 / `Connection refused` | 网络必须走代理时设 `TRAE_USE_PROXY=1` |
| 定时任务不跑了 | 仓库连续 60 天无提交会被禁用 schedule，手动 Run workflow 恢复 |

退出码 `0` 包含“待补签 / 待确认 / 暂无可领 / 未开放”等设计内降级或中性结果；`1` 表示凭证错误、缺设备号、参数错误、Qoder 协议 / 明确领取错误或网络重试耗尽。

## 安全提醒

- 脚本不写明文 token 文件；Qoder 不保存 PAT、刷新令牌或任何状态。环境变量仍可能被终端历史、同用户进程或调试输出看到，本地只建议临时注入。
- PAT 为 CI 单独创建，选择合理有效期与最小权限。
- 日志、自检中 Trae 设备号已打码；Summary / 通知不含 token、uid、设备号。脚本从不打印 Qoder 原始响应，并对错误文本移除 PAT、任务令牌、`Bearer` 及 `pt-` / `jt-` 前缀。
- 不要多处同时签到：Trae 按“设备 + 账号”判当日状态；Qoder 只支持单账号，不伪造设备身份。

## 测试与文件

```bash
python -m unittest discover -s tests -v
```

均为离线测试，零第三方依赖；覆盖两套解密、JWT / 状态 / 冷却、WorkBuddy / Trae 签到、Qoder PAT 换取、每日活动筛选、10:00 前零请求、跨日 `CLAIMED` 幂等复核、额度回读、401 重换一次、额度 403 不重换、拒绝重定向、脱敏、不写文件、汇总退出码等。CI 用 Python 3.10 / 3.11 / 3.13 运行语法检查和测试；线上 Qoder 验收可在本地临时环境变量或私有仓库 workflow_dispatch 完成。

```text
.
├── checkin.py                      # 唯一脚本：解密 + 三平台签到 + 汇总
├── tests/test_checkin.py           # 离线单元测试
├── README.md
├── .gitignore
├── .github/workflows/checkin.yml   # 定时签到（4 个错峰时段）
└── .github/workflows/test.yml      # 语法检查 + 单元测试
```

运行时仅在脚本目录生成 `.trae_checkin_state.json`（Trae 专用，无 token）。Qoder 不生成文件。

## 参考
- Qoder 官方参考：docs.qoder.com/zh/cli/sdk/authentication
- Qoder：wzhu22750-lang/qoder_checkin、G57651/dsh-dual-checkin、L0NE-6/Qoder-Daily 
- WorkBuddy / Trae：FXmonkey/workbuddy_auto_checkin、L0NE-6/Trae-AutoCheckin、baokun-l/trae-work-checkin、88lin/workbuddy-auto-signin、spirodelazz/ide-daily-checkin、wallechfox/Trae-Checkin、techysy/CreditDaddy
