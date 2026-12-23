#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WorkBuddy 每日签到 + 猫猫旅行 ＋ Trae 每日签到 ＋ Qoder 每日签到（单文件版，纯标准库）。

本地：直接 `python checkin.py` 即可，一条命令跑完：
      · WorkBuddy：从本机登录态后台解密 token（无窗口 Node 子进程），签到 + 猫猫旅行；
      · Trae：直接离线解密 storage.json 里的凭据与设备号，签到领积分；
      · Qoder：读取当前环境变量 QODER_PAT（`pt-` 开头），不写本地文件、不碰客户端登录态；
        未配置 QODER_PAT 时跳过，不影响前两个模块。
      WorkBuddy / Trae 都不需要提前打开或登录客户端。
      `python checkin.py --print-token` 从本机登录态解密并打印 token
      （仅本机，不写任何本地文件；`--refresh` 已移除）。
      `python checkin.py --status` 全链路只读查询（WorkBuddy + 猫猫 + Trae；
      配置了 QODER_PAT 时也包含 Qoder），不领取、不派出、不签到；
      `--force` 让 Trae 忽略当日状态文件重新查。
云端：GitHub Actions 只认环境变量 Secrets，不读取本机登录态、不启动客户端；
      Qoder 在本地和云端都只需 QODER_PAT：每轮换短期任务令牌，只留在内存；
      不保存刷新令牌，不写状态或缓存。

设计要点：
  1. 三个模块彼此隔离：任一模块异常都不影响其他模块的结果；
  2. 幂等：先查状态，已签不重领；Trae 当天成功结果记入状态文件；Qoder 无状态；
  3. 猫猫模块异常不影响 WorkBuddy 签到结论；Qoder 未配置不算失败；
  4. token 只在内存与本地文件中流转，日志脱敏，不落命令行；Qoder 不落本地。
纯标准库，零第三方依赖。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

# 全脚本统一使用北京时间（日志、状态日期、冷却时间），避免 runner 是 UTC 时混乱
BJ_TZ = timezone(timedelta(hours=8))

API_BASE = os.environ.get("WORKBUDDY_ENDPOINT", "https://www.codebuddy.cn").rstrip("/")
CHECKIN_STATUS_URL = f"{API_BASE}/v2/billing/meter/checkin-activity-status"
DAILY_CHECKIN_URL = f"{API_BASE}/v2/billing/meter/daily-checkin"
TRAVEL_BASE = f"{API_BASE}/v2/activity/growth/buddy/travel"
REQUEST_TIMEOUT = 20
MAX_RETRY = 3
CODE_NO_NETWORK = -1

# ---- 本地 token 解密相关 ----
AUTH_TIMEOUT = 120.0
AUTH_TIMEOUT_SLICE = 45.0
AUTH_TIMEOUT_STEP = 2.0
INPUT_LIMIT = 65536
OUTPUT_LIMIT = 65536
# 两个模块的 token 形态一致，全脚本只定义一次；调用处用 fullmatch，无需再加锚点
TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/-]+=*")

_WIN_AUTH_FILE = (
    Path(os.environ.get("LOCALAPPDATA", ""))
    / "CodeBuddyExtension"
    / "Data/Public/auth/workbuddy-desktop.info"
)
_MAC_AUTH_FILE = (
    Path.home()
    / "Library/Application Support/CodeBuddyExtension"
    / "Data/Public/auth/workbuddy-desktop.info"
)
# Trae 模块的本地状态文件（只存当日结果/冷却，不存任何 token）
HERE = Path(__file__).resolve().parent
STATE_FILE = HERE / ".trae_checkin_state.json"

# 固定代码只出现在 argv；加密信封走 stdin，构建材料不出本进程。仅支持 sym-v1 / suite 1。
# 以 ELECTRON_RUN_AS_NODE=1 启动客户端二进制，不打开应用窗口，也不需要用户先登录。
AUTH_HELPER_JS = r"""
'use strict';
const crypto = require('crypto');
const inputLimit = 65536;
const failure = reason => { throw {reason}; };
const object = x => x !== null && typeof x === 'object' && !Array.isArray(x);
function base64(value, length) {
  if (typeof value !== 'string' || value.length > inputLimit) failure('INVALID_FORMAT');
  const bytes = Buffer.from(value, 'base64');
  if (bytes.toString('base64') !== value || (length !== undefined && bytes.length !== length))
    failure('INVALID_FORMAT');
  return bytes;
}
function utf8(bytes) {
  const text = bytes.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(bytes)) failure('INVALID_FORMAT');
  return text;
}
function decode(value) {
  if (!object(value) || Object.keys(value).sort().join(',') !== '$wbEncrypted,envelope' || value.$wbEncrypted !== 1)
    failure('UNSUPPORTED_ENVELOPE');
  let envelope;
  try { envelope = JSON.parse(utf8(base64(value.envelope))); }
  catch (e) { failure(e.reason || 'INVALID_FORMAT'); }
  if (!object(envelope) || !Number.isInteger(envelope.suite)) failure('INVALID_FORMAT');
  if (envelope.suite !== 1) failure('UNSUPPORTED_ENVELOPE');
  if (Object.keys(envelope).sort().join(',') !== 'authTag,ciphertext,keyId,nonce,suite' ||
      typeof envelope.keyId !== 'string' || !/^[0-9a-f]{16}$/.test(envelope.keyId)) failure('INVALID_FORMAT');
  return {keyId: envelope.keyId, nonce: base64(envelope.nonce, 12),
    tag: base64(envelope.authTag, 16), ciphertext: base64(envelope.ciphertext)};
}
function nativeStorage() {
  try {
    const storage = process._linkedBinding('electron_browser_workbuddy_storage');
    if (typeof storage.loggerGet !== 'function') failure('RUNTIME_UNAVAILABLE');
    return storage;
  } catch (_) { failure('RUNTIME_UNAVAILABLE'); }
}
function decrypt(envelope) {
  let payload;
  try { payload = JSON.parse(nativeStorage().loggerGet()); }
  catch (_) { failure('RUNTIME_UNAVAILABLE'); }
  let key;
  let plaintext;
  try {
    if (!object(payload) || payload.version !== 1) failure('RUNTIME_UNAVAILABLE');
    let secret;
    try { secret = base64(payload.atRestSecretKey, 32); }
    catch (_) { failure('RUNTIME_UNAVAILABLE'); }
    const empty = secret.every(b => b === 0);
    secret.fill(0);
    if (empty) failure('RUNTIME_UNAVAILABLE');
    key = crypto.createHash('sha256').update(payload.atRestSecretKey, 'utf8').digest();
    payload = null;
    if (crypto.createHash('sha256').update(key).digest('hex').slice(0, 16) !== envelope.keyId)
      failure('KEY_MISMATCH');
    const lp = s => {
      const bytes = Buffer.from(s, 'utf8');
      const length = Buffer.alloc(4); length.writeUInt32BE(bytes.length);
      return Buffer.concat([length, bytes]);
    };
    const aad = Buffer.concat([Buffer.from('WB-AAD\0', 'ascii'), Buffer.from([1]),
      lp('WBEV1'), lp('sym-v1'), Buffer.from([0, 0, 0, 1]), lp(envelope.keyId), Buffer.from([2, 0, 0])]);
    try {
      const cipher = crypto.createDecipheriv('aes-256-gcm', key, envelope.nonce, {authTagLength: 16});
      cipher.setAAD(aad); cipher.setAuthTag(envelope.tag);
      plaintext = Buffer.concat([cipher.update(envelope.ciphertext), cipher.final()]);
    } catch (_) { failure('DECRYPT_FAILED'); }
    const token = utf8(plaintext);
    if (!token.length || token.length > 32768 || !/^[A-Za-z0-9._~+\/-]+=*$/.test(token))
      failure('INVALID_FORMAT');
    return token;
  } finally {
    if (key) key.fill(0);
    if (plaintext) plaintext.fill(0);
  }
}
let chunks = [], size = 0;
function reply(value) {
  process.stdout.write(JSON.stringify({version: 1, ...value}), () => process.exit(value.ok ? 0 : 1));
}
process.stdin.on('data', chunk => {
  size += chunk.length;
  if (size > inputLimit) reply({ok: false, reason: 'INVALID_FORMAT'});
  else chunks.push(chunk);
});
process.stdin.on('error', () => reply({ok: false, reason: 'HELPER_PROTOCOL'}));
process.stdin.on('end', () => {
  try {
    const request = JSON.parse(utf8(Buffer.concat(chunks))); chunks = [];
    if (!object(request) || request.version !== 1) failure('HELPER_PROTOCOL');
    if (request.operation === 'probe') {
      nativeStorage();
      if (!crypto.getCiphers().includes('aes-256-gcm')) failure('RUNTIME_UNAVAILABLE');
      reply({ok: true, electron: process.versions.electron || 'unknown'});
    } else if (request.operation === 'decrypt') {
      reply({ok: true, accessToken: decrypt(decode(request.value))});
    } else failure('HELPER_PROTOCOL');
  } catch (e) {
    const reasons = ['INVALID_FORMAT','UNSUPPORTED_ENVELOPE','RUNTIME_UNAVAILABLE',
      'KEY_MISMATCH','DECRYPT_FAILED','HELPER_PROTOCOL'];
    reply({ok: false, reason: reasons.includes(e.reason) ? e.reason : 'HELPER_PROTOCOL'});
  }
});
"""


def log(msg: str) -> None:
    line = f"[{datetime.now(BJ_TZ).strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    try:
        print(line, flush=True)
    except UnicodeEncodeError:
        # 按标准输出「实际」的编码降级（Windows 控制台常是 GBK），
        # 原来固定用 utf-8 往返等于原样再打印一次，仍会抛同一个异常。
        enc = getattr(sys.stdout, "encoding", None) or "utf-8"
        print(line.encode(enc, errors="replace").decode(enc, errors="replace"), flush=True)


def masked(value):
    """日志脱敏：长字符串只保留首尾。"""
    if isinstance(value, dict):
        return {k: masked(v) for k, v in value.items()}
    if isinstance(value, list):
        return [masked(v) for v in value]
    if isinstance(value, str) and len(value) > 24:
        return value[:6] + "***" + value[-4:]
    return value


def dig(obj, *keys):
    """逐层取值，任一层缺失返回 None。"""
    for k in keys:
        if isinstance(obj, dict) and k in obj:
            obj = obj[k]
        else:
            return None
    return obj


def unwrap(payload):
    """服务端统一 {code,msg,data} 信封，业务字段在 data 里。"""
    if isinstance(payload, dict) and isinstance(payload.get("data"), dict):
        return payload["data"]
    return payload if isinstance(payload, dict) else {}


def is_ci() -> bool:
    """云端环境：只走环境变量，绝不触碰本地登录态。

    `CI` 必须是 true/1 才算：不少本地工具会把 `CI=false` 也导出到环境里，
    而 `bool(os.environ.get("CI"))` 会把它当成云端，导致本地解密和
    `--print-token` 被莫名禁用。
    """
    if os.environ.get("GITHUB_ACTIONS"):
        return True
    return (os.environ.get("CI") or "").strip().lower() in ("true", "1")


def _env_flag(name: str) -> bool:
    """读布尔环境变量，1/true/yes/on 视为开启，其余（含空串）为关闭。"""
    return (os.environ.get(name) or "").strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int, minimum: int | None = None) -> int:
    """读整数环境变量，容忍「变量存在但值为空」与非法值。

    工作流里 `VAR: ${{ vars.X }}` 在变量未定义时会展开成空串，此时
    `os.getenv(name, default)` 返回的是 ""，直接 int() 会抛 ValueError。
    """
    raw = (os.environ.get(name) or "").strip()
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(minimum, value) if minimum is not None else value


# ---------------------------------------------------------------- 本地 token 解密

def _auth_candidates() -> list[Path]:
    """按优先级列出本机凭据文件。

    WorkBuddy 5.13.1 起把凭据迁移到 ~/.workbuddy/auth/workbuddy-desktop.info，
    旧路径（CodeBuddyExtension/...）仍保留但不再更新：必须先读新路径，否则
    会一直拿到冻结的旧 token，表现为「客户端明明换过、脚本这边却没变」。
    """
    override = os.environ.get("WORKBUDDY_AUTH_FILE")
    if override:
        p = Path(override)
        return [p] if p.exists() else []
    paths = [
        Path.home() / ".workbuddy" / "auth" / "workbuddy-desktop.info",   # 5.13.1+ 新位置
        _WIN_AUTH_FILE,
        _MAC_AUTH_FILE,
        Path.home() / ".local/share/CodeBuddyExtension/Data/Public/auth/workbuddy-desktop.info",
    ]
    return [p for p in paths if p.exists()]


def find_auth_file():
    files = _auth_candidates()
    return files[0] if files else None


def _versioned_runtime(app_dir: str):
    """新版客户端的「启动器 + versions/<版本>/WorkBuddy-app.exe」布局。

    WorkBuddy.exe 只是激活/升级壳：`-e <脚本>` 不会执行脚本，只会往 stdout 打
    activation-log 再拉起真正的客户端。真正的 Electron 二进制在 versions/<版本>/
    下，取版本号最大的那个；旧平铺安装没有这个目录，返回 None 由调用方回落。
    """
    vdir = os.path.join(app_dir, "versions")
    try:
        names = [n for n in os.listdir(vdir)
                 if os.path.isfile(os.path.join(vdir, n, "WorkBuddy-app.exe"))]
    except OSError:
        return None
    if not names:
        return None

    def ver_key(name: str):
        return tuple(int(p) if p.isdigit() else 0 for p in re.split(r"[.-]", name))

    best = max(names, key=ver_key)
    return os.path.abspath(os.path.join(vdir, best, "WorkBuddy-app.exe"))


def find_runtime():
    override = os.environ.get("WORKBUDDY_EXE")
    if override:
        if os.path.isfile(override):
            # 用户若把 WORKBUDDY_EXE 指到新版启动器壳，同样替它换到版本目录里的二进制
            versioned = _versioned_runtime(os.path.dirname(os.path.abspath(override)))
            return versioned or os.path.abspath(override)
        raise RuntimeError("WORKBUDDY_EXE 指向的文件不存在")
    home = os.path.expanduser("~")
    local = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    candidates = [os.path.join(local, "Programs", "WorkBuddy", "WorkBuddy.exe")]
    for name in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(name):
            candidates.append(os.path.join(os.environ[name], "WorkBuddy", "WorkBuddy.exe"))
    for root in ("C:/", "D:/", "E:/"):
        candidates.append(os.path.join(root, "WorkBuddy", "WorkBuddy.exe"))
        candidates.append(os.path.join(root, "Program Files (x86)", "workbuddy", "WorkBuddy.exe"))
        candidates.append(os.path.join(root, "Program Files", "WorkBuddy", "WorkBuddy.exe"))
    # macOS：登录态文件本来就支持，运行时却只在 Windows 路径里找，会白白报「未找到客户端」
    candidates.append("/Applications/WorkBuddy.app/Contents/MacOS/WorkBuddy")
    candidates.append(os.path.join(home, "Applications", "WorkBuddy.app", "Contents", "MacOS", "WorkBuddy"))
    for path in candidates:
        if os.path.isfile(path):
            # 新版先找 versions/<版本>/WorkBuddy-app.exe：启动器壳不能当 node 跑脚本
            return _versioned_runtime(os.path.dirname(path)) or os.path.abspath(path)
    found = _registry_runtime()
    if found:
        return _versioned_runtime(os.path.dirname(found)) or found
    raise RuntimeError("未找到 WorkBuddy 客户端安装位置，可设置 WORKBUDDY_EXE 环境变量")


def _registry_runtime():
    try:
        import winreg
    except ImportError:
        return None
    subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | view) as root:
                    for i in range(winreg.QueryInfoKey(root)[0]):
                        try:
                            with winreg.OpenKey(root, winreg.EnumKey(root, i)) as entry:
                                name, _ = winreg.QueryValueEx(entry, "DisplayName")
                                if not isinstance(name, str) or "workbuddy" not in name.lower():
                                    continue
                                icon, _ = winreg.QueryValueEx(entry, "DisplayIcon")
                                if isinstance(icon, str):
                                    path = icon.split(",")[0].strip().strip('"')
                                    if os.path.isfile(path):
                                        return os.path.abspath(path)
                        except OSError:
                            continue
            except OSError:
                continue
    return None


# 只把运行时必需的系统变量传给解密助手，避免把 TRAE_* / 其他 Secrets 泄漏给子进程
_HELPER_ENV_ALLOW = {
    "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP",
    "USERPROFILE", "USERNAME", "APPDATA", "LOCALAPPDATA", "HOME", "HOMEDRIVE", "HOMEPATH",
    "SYSTEMDRIVE", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA",
    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
    "LANG", "LC_ALL", "LC_CTYPE", "DISPLAY", "XDG_RUNTIME_DIR", "TZ",
}


def _helper_env() -> dict:
    env = {k: v for k, v in os.environ.items() if k.upper() in _HELPER_ENV_ALLOW}
    env["ELECTRON_RUN_AS_NODE"] = "1"
    return env


def run_helper(exe, request):
    data = json.dumps(dict(request, version=1), ensure_ascii=True).encode("ascii")
    env = _helper_env()
    proc = subprocess.Popen(
        [exe, "-e", AUTH_HELPER_JS],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, shell=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    deadline = time.monotonic() + AUTH_TIMEOUT
    wait = min(AUTH_TIMEOUT_SLICE, AUTH_TIMEOUT)
    sent = False
    while True:
        try:
            if sent:
                out, _ = proc.communicate(timeout=wait)
            else:
                sent = True
                out, _ = proc.communicate(data, timeout=wait)
            break
        except subprocess.TimeoutExpired:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.communicate()
                raise RuntimeError("解密助手超时")
            wait = max(min(wait * AUTH_TIMEOUT_STEP, remaining), 0.5)
            log(f"   · 解密助手仍在启动，继续等待（总时限剩余 {remaining:.0f} 秒）")
    if len(out) > OUTPUT_LIMIT:
        raise RuntimeError("解密助手输出超限")
    # 客户端外壳可能往 stdout 掺日志行：逐行找形如 {"ok": ...} 的那行，
    # 不假定整个 stdout 就是一段 JSON。
    reply = None
    for line in reversed(out.decode("utf-8", "replace").splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            candidate = json.loads(line)
        except ValueError:
            continue
        if isinstance(candidate, dict) and "ok" in candidate:
            reply = candidate
            break
    if reply is None:
        text = out.decode("utf-8", "replace").strip()
        head = text.splitlines()[0][:120] if text else "<无输出>"
        raise RuntimeError(f"解密助手返回无效结果（stdout 首行：{head}）")
    if reply.get("ok") is not True:
        raise RuntimeError("解密失败：" + str(reply.get("reason", "UNKNOWN")))
    return reply


def _local_auth_meta(auth_file=None):
    """从本地登录态补充账号信息（不取 token）。"""
    auth_file = auth_file or find_auth_file()
    if not auth_file:
        return {}
    try:
        data = json.loads(Path(auth_file).read_text(encoding="utf-8"))
    except Exception:
        return {}
    account = data.get("account") or {}
    nickname = account.get("nickname")
    nickname = nickname.strip() if isinstance(nickname, str) else ""  # 加密字段可能是 dict，跳过
    domain = (data.get("auth") or {}).get("domain")
    domain = domain.strip() if isinstance(domain, str) else ""
    eid = account.get("enterpriseId") or account.get("enterprise_id") or ""
    eid = eid.strip() if isinstance(eid, str) else ""
    return {
        "account_name": nickname or "本地账号",
        "uid": (account.get("uid") or "").strip() or None,
        "domain": domain or "www.workbuddy.cn",
        "enterprise_id": eid or None,
    }


def _decrypt_from_file(auth_file) -> str:
    """从单个登录态文件取明文 token：明文直接用，加密信封后台解密。"""
    try:
        session = json.loads(Path(auth_file).read_text(encoding="utf-8"))
    except Exception as e:
        raise RuntimeError(f"读取本地登录态失败: {e}")
    raw = (session.get("auth") or {}).get("accessToken")
    if isinstance(raw, str) and raw.strip():
        token = raw.strip()
    elif isinstance(raw, dict):
        log("   · 登录态为加密信封，正在后台解密（不打开 WorkBuddy 窗口，首次约 10~80 秒）…")
        token = run_helper(find_runtime(), {"operation": "decrypt", "value": raw})["accessToken"]
    else:
        raise RuntimeError("本地登录态缺少 accessToken，请先在 WorkBuddy 中登录过一次")
    if not (isinstance(token, str) and TOKEN_RE.fullmatch(token)):
        raise RuntimeError("token 格式异常")
    return token


def _decrypt_local_with_file() -> tuple[str, Path]:
    """从本机登录态取明文 token 及来源文件。

    凭据有新旧两个位置（5.13.1 起迁到 ~/.workbuddy/auth/，旧路径只留冻结副本），
    按优先级逐个尝试：前一个读不到、解不开或格式不对，就换下一个。
    """
    files = _auth_candidates()
    if not files:
        raise RuntimeError("未找到本地登录态文件")
    errors = []
    for idx, f in enumerate(files):
        try:
            token = _decrypt_from_file(f)
            if idx:
                log(f"   · 已改用凭据文件 {f}")
            return token, f
        except Exception as e:
            errors.append(f"{f}: {e}")
            if idx + 1 < len(files):
                log(f"   · 凭据 {f} 不可用（{e}），换下一个…")
    raise RuntimeError("；".join(errors))


def decrypt_local_token() -> str:
    """从本机登录态取明文 token（仅内存使用，不写任何本地文件）。"""
    return _decrypt_local_with_file()[0]


def local_workbuddy_creds() -> dict | None:
    """从本机登录态在内存中组装完整凭据，不落盘；云端环境禁用。"""
    if is_ci():
        log("[x] 云端环境不支持从本机登录态读取，请使用 GitHub Secrets")
        return None
    try:
        token, auth_file = _decrypt_local_with_file()
    except RuntimeError as e:
        log(f"[x] 从本机登录态获取 token 失败：{e}")
        return None
    creds = {
        "access_token": token,
        "account_name": "本地账号",
        "uid": None,
        "domain": "www.workbuddy.cn",
        "enterprise_id": None,
    }
    for key, value in _local_auth_meta(auth_file).items():
        if value:
            creds[key] = value
    return creds


# ---------------------------------------------------------------- 凭证

def _creds_from_env() -> dict | None:
    token = os.environ.get("WORKBUDDY_ACCESS_TOKEN", "").strip()
    if not token or token.startswith("{"):
        return None
    return {
        "access_token": token,
        "account_name": os.environ.get("WORKBUDDY_ACCOUNT_NAME", "环境变量账号"),
        "uid": os.environ.get("WORKBUDDY_UID", "").strip() or None,
        "domain": os.environ.get("WORKBUDDY_DOMAIN", "www.codebuddy.cn").strip(),
        "enterprise_id": os.environ.get("WORKBUDDY_ENTERPRISE_ID", "").strip() or None,
    }


def load_credentials() -> dict | None:
    # 云端：只用 Secrets 注入的环境变量，绝不读本地文件/启动客户端
    if is_ci():
        creds = _creds_from_env()
        if creds:
            log(f"   使用环境变量 (账号: {creds['account_name']})")
        else:
            log("[x] 云端模式仅从环境变量读取凭证，请检查 Secrets")
        return creds

    # 本地：环境变量 → 自动从本机登录态解密（不读写任何本地配置文件）
    creds = _creds_from_env()
    if creds:
        log(f"   使用环境变量 (账号: {creds['account_name']})")
        return creds

    creds = local_workbuddy_creds()
    if creds:
        log(f"   使用本机登录态（自动解密）(账号: {creds['account_name']})")
        return creds

    log("[x] 未找到任何 token 来源")
    return None


def _build_headers(creds: dict) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {creds['access_token']}",
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": "WorkBuddy-Checkin/3.0",
    }
    if creds.get("uid"):
        headers["X-User-Id"] = creds["uid"]
    if creds.get("domain"):
        headers["X-Domain"] = creds["domain"]
    eid = creds.get("enterprise_id")
    if eid:
        headers["X-Enterprise-Id"] = eid
        headers["X-Tenant-Id"] = eid
    return headers


def request(url, headers, method="GET", payload=None, retry=True):
    """带有限重试的请求；写操作靠服务端幂等。"""
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    attempt = 0
    while True:
        attempt += 1
        try:
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
                raw = resp.read().decode("utf-8", "replace")
                try:
                    return resp.status, json.loads(raw) if raw else {}
                except ValueError:
                    return resp.status, {"raw": raw[:300]}
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(raw) if raw else {}
            except ValueError:
                parsed = {"raw": raw[:300]}
            transient = e.code == 429 or 500 <= e.code < 600
            if retry and attempt < MAX_RETRY and (300 <= e.code < 400 or transient):
                log(f"   · 收到 {e.code}，退避重试（{attempt}/{MAX_RETRY}）")
                time.sleep(min(0.8 * (2 ** (attempt - 1)), 8.0))
                continue
            return e.code, parsed
        except Exception as e:
            if not retry or attempt >= MAX_RETRY:
                return CODE_NO_NETWORK, {"error": f"{type(e).__name__}: {e}"}
            log(f"   · 请求异常，退避重试（{attempt}/{MAX_RETRY}）")
            time.sleep(min(0.8 * (2 ** (attempt - 1)), 8.0))


def api_ok(code, body):
    return 200 <= code < 300 and (not isinstance(body, dict) or body.get("code", 0) == 0)


# ---------------------------------------------------------------- 签到

def _already_checked_in(code, body):
    if isinstance(body, dict):
        msg = str(body.get("msg") or "")
        if body.get("code") == 10001 or "已签" in msg:
            return True
    return False


def _fmt_already(status, via="今日已签过"):
    parts = []
    for label, key in (("今日 +%s", "today_credit"), ("连续 %s 天", "streak_days"),
                       ("累计 %s 积分", "total_credits")):
        if dig(status, key) is not None:
            parts.append(label % dig(status, key))
    return f"{via}（{'，'.join(parts)}）" if parts else via


def _fmt_progress(status, via="今日未签到"):
    parts = []
    for label, key in (("连续 %s 天", "streak_days"), ("累计 %s 积分", "total_credits")):
        if dig(status, key) is not None:
            parts.append(label % dig(status, key))
    return f"{via}（{'，'.join(parts)}）" if parts else via


def run_checkin(headers, status_only: bool = False):
    """查状态 → 未签才领。返回 (ok, 汇报 dict)。status_only 时不发领取请求。"""
    scode, sbody = request(CHECKIN_STATUS_URL, headers, method="POST", payload={})
    log(f"  [签到-状态] HTTP {scode} {json.dumps(masked(sbody), ensure_ascii=False)}")
    if scode == CODE_NO_NETWORK:
        return False, {"result": "NETWORK", "report": "网络不可达，签到未完成"}
    if scode in (401, 403):
        return False, {"result": "AUTH", "report": f"认证被拒（HTTP {scode}）"}
    if not (200 <= scode < 300):
        return False, {"result": "ERROR", "report": f"状态接口异常（HTTP {scode}）"}

    status = unwrap(sbody)
    if dig(status, "active") is False:
        name = dig(status, "activity_name")
        return True, {"result": "INACTIVE", "report": "签到活动未开启" + (f"（{name}）" if name else "")}
    if dig(status, "today_checked_in") in (True, 1):
        return True, {"result": "ALREADY", "report": _fmt_already(status)}
    if status_only:
        return True, {"result": "NOT_CHECKED", "report": _fmt_progress(status, "今日未签到（只读查询，未领取）")}

    ccode, cbody = request(DAILY_CHECKIN_URL, headers, method="POST", payload={})
    log(f"  [签到-领取] HTTP {ccode} {json.dumps(masked(cbody), ensure_ascii=False)}")
    if ccode == CODE_NO_NETWORK:
        return False, {"result": "NETWORK", "report": "领取请求未送达，签到未完成"}
    if ccode in (401, 403):
        return False, {"result": "AUTH", "report": f"认证被拒（HTTP {ccode}）"}
    if _already_checked_in(ccode, cbody):
        _, fresh = request(CHECKIN_STATUS_URL, headers, method="POST", payload={})
        return True, {"result": "ALREADY", "report": _fmt_already(unwrap(fresh), via="今日已签过（服务端判定）")}

    d = unwrap(cbody)
    credit = dig(d, "credit") or dig(d, "today_credit") or dig(d, "points")
    if credit is not None:
        _, fresh = request(CHECKIN_STATUS_URL, headers, method="POST", payload={})
        s = unwrap(fresh)
        bonus = "，且为连签奖励日" if dig(s, "is_streak_day") else ""
        streak, cum = dig(s, "streak_days"), dig(s, "total_credits")
        tail = f"（连续 {streak} 天{'，累计 ' + str(cum) + ' 积分' if cum is not None else ''}）" if streak is not None else ""
        return True, {"result": "CLAIMED", "credit": credit,
                      "report": f"成功领取 {credit} 积分{bonus}{tail}"}

    if isinstance(cbody, dict) and ("code" in cbody or "msg" in cbody):
        # 200 + code=0 但没带积数字段：不直接判失败，回查一次状态确认是否已到账
        if 200 <= ccode < 300 and cbody.get("code", 0) == 0:
            _, fresh = request(CHECKIN_STATUS_URL, headers, method="POST", payload={})
            s = unwrap(fresh)
            if dig(s, "today_checked_in") in (True, 1):
                return True, {"result": "CLAIMED", "report": _fmt_already(s, via="领取成功（回查已到账）")}
            return False, {"result": "UNKNOWN", "report": "领取接口返回成功但未识别到积分，回查状态仍未签到"}
        return False, {"result": "ERROR", "report": f"领取失败：{cbody.get('msg') or cbody.get('code')}（HTTP {ccode}）"}
    return False, {"result": "UNKNOWN", "report": "未识别的领取返回"}


# ---------------------------------------------------------------- 猫猫旅行

def _fmt_eta(arrive_at, server_now):
    """秒级时间戳差 → 人类可读；数据缺失不编造。"""
    if arrive_at is None or server_now is None:
        return ""
    try:
        left = int(arrive_at) - int(server_now)
    except (TypeError, ValueError):
        return ""
    if left <= 0:
        return "，已到家待领"
    if left < 3600:
        return f"，约 {max(1, left // 60)} 分钟后到家"
    return f"，约 {left / 3600:.1f} 小时后到家"


def run_buddy(headers, do_depart: bool = True, status_only: bool = False):
    """先领已到家的旅行积分，再判断是否派出新一趟。status_only 时不领也不派。"""
    notes: list[str] = []
    try:
        scode, sbody = request(TRAVEL_BASE + "/status", headers, method="GET")
        log(f"  [猫猫-状态] HTTP {scode} {json.dumps(masked(sbody), ensure_ascii=False)}")
        if scode == CODE_NO_NETWORK:
            return {"result": "NETWORK", "report": "网络不可达，猫猫未处理"}
        if scode in (401, 403):
            return {"result": "AUTH", "report": f"猫猫认证被拒（HTTP {scode}）"}
        if not (200 <= scode < 300):
            return {"result": "ERROR", "report": f"旅行状态接口异常（HTTP {scode}）"}

        body = unwrap(sbody)
        travel = dig(body, "state")
        daily_limit = bool(dig(body, "daily_limit_reached"))

        if status_only:
            if travel == "traveling":
                loc = dig(body, "location", "name") or "?"
                report = f"旅行中（{loc}{_fmt_eta(dig(body, 'arrive_at'), dig(body, 'server_now'))}）（只读查询）"
            elif travel == "arrived":
                report = "已到家待领（只读查询，未领取积分）"
            elif travel == "idle":
                report = ("空闲，今日名额已用完" if daily_limit else "空闲，可派出") + "（只读查询，未派出）"
            else:
                report = f"未识别的旅行状态：{travel}（只读查询）"
            return {"result": "READONLY", "report": report}

        # 1) 已到家 → 先领礼物
        if travel == "arrived":
            ccode, cbody = request(TRAVEL_BASE + "/claim", headers, method="POST",
                                   payload={"record_id": dig(body, "record_id")})
            log(f"  [猫猫-领礼物] HTTP {ccode} {json.dumps(masked(cbody), ensure_ascii=False)}")
            got = dig(unwrap(cbody), "reward_credit")
            if api_ok(ccode, cbody) and got is not None:
                notes.append(f"领旅行礼物 +{got} 积分")
                travel = "idle"
            else:
                return {"result": "ERROR", "report": f"领礼物失败：{dig(cbody, 'msg') or '未知'}（HTTP {ccode}）"}

        elif travel == "traveling":
            loc = dig(body, "location", "name") or "?"
            notes.append(f"旅行中（{loc}{_fmt_eta(dig(body, 'arrive_at'), dig(body, 'server_now'))}）")

        # 2) 在途中 → 不派出
        if travel == "traveling":
            return {"result": "IN_TRIP", "report": "；".join(notes) or "猫猫在旅行中，无需派出"}

        # 3) 空闲 → 视名额派出
        if travel == "idle":
            if daily_limit:
                return {"result": "LIMIT_REACHED", "report": "；".join(notes + ["今日旅行名额已用完，不再派出"])}
            if not do_depart:
                return {"result": "IDLE", "report": "；".join(notes + ["猫猫空闲（本次不派出）"])}

            kcode, kbody = request(TRAVEL_BASE + "/config", headers, method="GET")
            log(f"  [猫猫-目的地] HTTP {kcode} {json.dumps(masked(kbody), ensure_ascii=False)}")
            locs = dig(unwrap(kbody), "locations")
            if not locs or not isinstance(locs[0], dict):
                return {"result": "ERROR", "report": "未取到可派目的地"}
            loc = locs[0]
            dcode, dbody = request(TRAVEL_BASE + "/depart", headers, method="POST",
                                   payload={"location_id": loc.get("id")})
            log(f"  [猫猫-派出] HTTP {dcode} {json.dumps(masked(dbody), ensure_ascii=False)}")
            if 200 <= dcode < 300:
                depart = unwrap(dbody)
                name = dig(depart, "location", "name") or loc.get("name") or "?"
                dur = dig(depart, "duration_hours") or dig(depart, "location", "duration_hours")
                notes.append(f"已派猫猫去{name}{f'（约 {dur} 小时后回）' if dur else ''}")
                return {"result": "DEPARTED", "report": "；".join(notes)}
            msg = dig(unwrap(dbody), "msg") or dig(dbody, "msg") or ""
            if "limit" in str(msg).lower() or dcode == 429:
                return {"result": "LIMIT_REACHED", "report": "；".join(notes + ["今日旅行名额已用完，不再派出"])}
            return {"result": "ERROR", "report": f"派出失败：{msg or '未知'}（HTTP {dcode}）"}

        # 兜底：未知状态不做写操作，避免误派误领
        return {"result": "UNKNOWN_STATE", "report": f"未识别的旅行状态：{travel}"}
    except Exception as e:
        return {"result": "ERROR", "report": f"猫猫模块异常（{type(e).__name__}: {e}）"}


# ========================= Trae 签到模块（新增，原 WorkBuddy 功能完整保留） =========================
UG_HOST = "https://api.trae.cn"
EP_STATUS = UG_HOST + "/trae/api/v2/ug/checkin_credits/status"
EP_CLAIM = UG_HOST + "/trae/api/v2/ug/checkin_credits/claim"

IDE_VERSION = "1.107.1"
UA = "Trae/" + IDE_VERSION
REQ_BODY = '{"req_source": 1}'

AUTH_FAIL_CODES = (1001, 1002, 20405, 401, 403)
ALREADY_CODES = (9004, 9095)
RATE_CODE = 9074
# 这些结果是「可接受」的：签到成功 / 今日已签 / 只读查询 / 未开放 / 待下一轮补签
TRAE_OK_STATUS = ("签到成功", "已签到", "今日已签", "今日未签", "未开放", "待补签", "待确认")
RATE_HTTP = (429, 500, 502, 503, 504)
TIMEOUT = 30
DEVICE_RE = re.compile(r"^\d{12,20}$")

# 本脚本只读 accessToken，从不调用 ExchangeToken 续期。
# Trae 的 refreshToken 是轮换链：用一次就作废旧的，新链只落在调用方手里。
# 脚本续期成功 = 客户端手里那条链作废 = 下次客户端续期失败、要求重新登录。
# 因此续期能力被整体移除，过期一律交回客户端处理（见 refresh_removed_hint）。

STORAGE_KEY = "iCubeAuthInfo://icube.cloudide"
SALT_A = bytes([82, 9, 106, 213, 48, 54, 165, 56, 191, 64, 163, 158, 129, 243, 215, 251,
                124, 227, 57, 130, 155, 47, 255, 135, 52, 142, 67, 68, 196, 222, 233, 203,
                84, 123, 148, 50, 166, 194, 35, 61, 238, 76, 149, 11, 66, 250, 195, 78,
                8, 46, 161, 102, 40, 217, 36, 178, 118, 91, 162, 73, 109, 139, 209, 37])
SALT_B = bytes([31, 221, 168, 51, 136, 7, 199, 49, 177, 18, 16, 89, 39, 128, 236, 95,
                96, 81, 127, 169, 25, 181, 74, 13, 45, 229, 122, 159, 147, 201, 156, 239,
                160, 224, 59, 77, 174, 42, 245, 176, 200, 235, 187, 60, 131, 83, 153, 97,
                23, 43, 4, 126, 186, 119, 214, 38, 225, 105, 20, 99, 85, 33, 12, 125])
SALT_AES = bytes(a ^ b for a, b in zip(SALT_A, SALT_B))


def today() -> str:
    return datetime.now(BJ_TZ).strftime("%Y-%m-%d")


def mask_device_id(value) -> str:
    """日志脱敏：设备号只保留首尾各 4 位，避免出现在公开的 Actions 日志里。"""
    text = str(value or "").strip()
    if not text:
        return "-"
    if len(text) <= 8:
        return "***"
    return text[:4] + "***" + text[-4:]


# ------------------------------------------------------------------ AES-128-CBC（纯标准库）

def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _build_sbox() -> list[int]:
    inv = [0] * 256
    for i in range(1, 256):
        for j in range(1, 256):
            if _gmul(i, j) == 1:
                inv[i] = j
                break
    box = [0] * 256
    for i in range(256):
        x, s = inv[i] if i else 0, inv[i] if i else 0
        for _ in range(4):
            x = ((x << 1) | (x >> 7)) & 0xFF
            s ^= x
        box[i] = s ^ 0x63
    return box


SBOX = _build_sbox()
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _aes_expand(key: bytes) -> list[list[int]]:
    w = [list(key[i * 4:i * 4 + 4]) for i in range(4)]
    for i in range(4, 44):
        t = w[i - 1][:]
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


def _round_key(w, r: int) -> list[int]:
    words = w[r * 4:r * 4 + 4]
    return [words[c][k] for c in range(4) for k in range(4)]


def _inv_shift(s: list[int]) -> list[int]:
    return [s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15], s[12], s[9], s[6], s[3]]


def _inv_mix(s: list[int]) -> list[int]:
    out = []
    for c in range(4):
        a = s[c * 4:c * 4 + 4]
        out += [_gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9),
                _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13),
                _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11),
                _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)]
    return out


def aes128_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    w = _aes_expand(key)
    out, prev = bytearray(), list(iv)
    for off in range(0, len(data), 16):
        block = list(data[off:off + 16])
        if len(block) != 16:
            raise ValueError("密文长度不是 16 的倍数")
        s = [a ^ b for a, b in zip(block, _round_key(w, 10))]
        for r in range(9, 0, -1):
            s = _inv_shift(s)
            s = [INV_SBOX[b] for b in s]
            s = [a ^ b for a, b in zip(s, _round_key(w, r))]
            s = _inv_mix(s)
        s = _inv_shift(s)
        s = [INV_SBOX[b] for b in s]
        s = [a ^ b for a, b in zip(s, _round_key(w, 0))]
        out.extend(a ^ b for a, b in zip(s, prev))
        prev = block
    return bytes(out)


def decrypt_storage_value(value: str) -> str:
    """解 Trae storage.json 里的 tc 信封（AES-128-CBC + SHA512 校验）。"""
    buf = base64.b64decode(value.strip())
    if len(buf) < 38:
        raise ValueError("凭据信封过短")
    header = buf[:6]
    if header == bytes([18, 57, 32, 32, 2, 3]):
        raise ValueError("AES_PRIVATE 信封不支持：请在 Trae 客户端登录后重试，或改用 TRAE_ACCESS_TOKEN")
    if header != bytes([0x74, 0x63, 0x05, 0x10, 0, 0]):
        raise ValueError("未知信封类型: " + header.hex())
    digest = hashlib.sha512(buf[6:38]).digest()
    final = hashlib.sha512(digest + SALT_AES).digest()
    plain = aes128_cbc_decrypt(final[:16], final[16:32], buf[38:])[64:]
    pad = plain[-1] if plain else 0
    if 1 <= pad <= 16:
        plain = plain[:-pad]
    else:
        plain = plain.rstrip(b"\x00").rstrip()
    return plain.decode("utf-8", "replace")


# ------------------------------------------------------------------ 本机凭据

def storage_paths():
    override = os.getenv("TRAE_STORAGE_PATH", "").strip()
    if override:
        if os.path.isfile(override):
            yield override
        return
    home = os.path.expanduser("~")
    appdata = os.getenv("APPDATA") or os.path.join(home, "AppData", "Roaming")
    names = ("Trae CN", "TRAE SOLO CN", "TRAE SOLO", "Trae")
    sub = ("User", "globalStorage", "storage.json")
    for base in (appdata, os.path.join(home, "Library", "Application Support"),
                 home, os.path.join(home, ".config")):
        for name in names + (".trae-cn", ".trae"):
            p = os.path.join(base, name, *sub)
            if os.path.isfile(p):
                yield p


def valid_device_id(value) -> bool:
    return bool(DEVICE_RE.match(str(value or "").strip()))


def device_id_in(storage: dict) -> str:
    prefix = "iCubeAuthInfo://icube-dc:"
    for key, value in storage.items():
        if key.startswith(prefix) and valid_device_id(key[len(prefix):]):
            return key[len(prefix):].strip()
        if key.rstrip(":") == "iCubeAuthInfo://icube-dc" and valid_device_id(value):
            return str(value).strip()
    return ""


def parse_auth(value: str) -> dict:
    text = value.strip()
    if not text.startswith("{"):
        text = decrypt_storage_value(text)
    return json.loads(text)


def local_account():
    """从本机 storage.json 解出账号、设备号和 accessToken（只读，不取设备私钥）。"""
    for path in storage_paths():
        try:
            storage = json.loads(Path(path).read_text(encoding="utf-8"))
        except Exception as e:
            log(f"  · 读取 {path} 失败：{e}")
            continue
        enc = storage.get(STORAGE_KEY)
        did = device_id_in(storage)
        if not enc:
            log(f"  · {path} 没有 {STORAGE_KEY}，跳过")
            continue
        try:
            auth = parse_auth(enc)
        except Exception as e:
            log(f"  · {path} 凭据解密失败：{e}")
            continue
        token = str(auth.get("token") or "").strip()
        refresh = str(auth.get("refreshToken") or "").strip()
        if not (token or refresh):
            continue
        return {
            "accessToken": token, "refreshToken": refresh,
            "uid": str(auth.get("userId") or "").strip(),
            "name": str(auth.get("nickname") or "").strip() or "本地账号",
            "deviceId": did, "_local": True,
            "expiredAt": str(auth.get("expiredAt") or "").strip(),
            "_source": path,
        }
    return None


# ------------------------------------------------------------------ 状态 / HTTP

def _load_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_json(path: Path, data: dict) -> None:
    try:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)
    except Exception as e:
        log(f"  · 写入 {path.name} 失败：{e}")


def load_state() -> dict:
    state = _load_json(STATE_FILE)
    if state.get("date") != today():
        state = {"date": today(), "done": {}, "cooldown": {}}
    state.setdefault("done", {})
    state.setdefault("cooldown", {})
    return state


def jwt_exp(token: str) -> int:
    try:
        part = token.split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        for key in ("exp", "TokenExpireAt", "tokenExpireAt"):
            raw = payload.get(key)
            if raw in (None, ""):
                continue
            value = float(str(raw).strip())
            return int(value / 1000 if value > 10 ** 11 else value)
    except Exception:
        pass
    return 0


def jwt_uid(token: str) -> str:
    try:
        part = token.split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return str((payload.get("data") or {}).get("id") or "")
    except Exception:
        return ""


def annotate(level: str, msg: str) -> None:
    """GitHub Actions 注解（不进时间戳前缀，否则不会被解析成注解）。

    本地运行时原样打印，不影响阅读。
    """
    print(f"::{level}::{msg}", flush=True)


DEFAULT_WARN_DAYS = 7


def warn_days() -> int:
    """临期提醒阈值（天）。空串或非法值一律回落到 DEFAULT_WARN_DAYS，避免 int("") 直接崩。"""
    return _env_int("TOKEN_WARN_DAYS", DEFAULT_WARN_DAYS, minimum=1)


def warn_token_expiry(label: str, token: str, secret: str, hint: str = "") -> int | None:
    """检查静态 token 的剩余寿命，临期时在 CI 里亮黄条。

    云端两个产品的 token 都是 Secret 里的静态快照，没有任何自动续期路径，
    到期那一轮才会以 401 的形式暴露出来。这里提前 N 天提醒，避免「某天突然红了」。

    返回剩余天数（取整，已过期为负数）；解析不出 exp 时返回 None。
    """
    if not str(token or "").strip():
        log(f"  · {label}：没有 accessToken（本脚本不续期，只有 refreshToken 签不了到）")
        return None
    exp = jwt_exp(token or "")
    if not exp:
        log(f"  · {label}：token 无 exp 字段，无法判断剩余时间（不一定是错，服务端会兜底校验）")
        return None
    left = exp - int(time.time())
    days = left // 86400
    if left <= 0:
        msg = f"{label} 的 {secret} 已过期，本轮会以鉴权失败告终，请更新该 Secret"
        log(f"  [!] {msg}")
        add_report(f"{label} token", "已过期", f"请更新 {secret}")
        if is_ci():
            annotate("error", msg + (f"（{hint}）" if hint else ""))
        return days
    if days < warn_days():
        when = datetime.fromtimestamp(exp, BJ_TZ).strftime("%Y-%m-%d %H:%M")
        msg = f"{label} 的 {secret} 将于 {when} 过期（还剩 {days} 天），请及时更新"
        log(f"  [!] {msg}")
        add_report(f"{label} token", f"临期（剩 {days} 天）", f"请更新 {secret}")
        if is_ci():
            annotate("warning", msg + (f"（{hint}）" if hint else ""))
        return days
    log(f"  · {label}：token 剩余 {days} 天")
    return days


def _account_uid(acc: dict) -> str:
    """账号 uid：优先用显式字段，缺失时从 accessToken 的 JWT 里取。

    当日状态文件以 uid 为键，uid 为空会导致无法复用已签结果。
    """
    uid = str(acc.get("uid") or "").strip()
    if uid:
        return uid
    return jwt_uid(str(acc.get("accessToken") or "")).strip()


_OPENER_CACHE: dict[bool, urllib.request.OpenerDirector] = {}


def _trae_opener():
    """Trae 请求的 opener：默认直连，设 TRAE_USE_PROXY=1 则跟随系统代理。

    默认绕过代理是历史行为（Trae 接口多数网络下可直连，多一层代理只是多一个
    可能出错的环节）。WorkBuddy 侧走系统代理，两边策略不同，详见 README。
    """
    use_proxy = _env_flag("TRAE_USE_PROXY")
    cached = _OPENER_CACHE.get(use_proxy)
    if cached is not None:
        return cached
    if not use_proxy:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    else:
        # 只取 http/https 两项：getproxies() 会把任何 *_PROXY 结尾的变量都当成代理，
        # 包括 TRAE_USE_PROXY 自己（会变成 scheme "trae_use"），这里过滤掉。
        proxied = {scheme: value for scheme, value in urllib.request.getproxies().items()
                   if scheme in ("http", "https")}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxied))
    _OPENER_CACHE[use_proxy] = opener
    return opener


def post_json(url: str, headers: dict, body: str = REQ_BODY, timeout: int = TIMEOUT,
              retry: bool = True):
    """POST JSON，对网络异常与 429/5xx 做有限退避重试（4xx 不重试）。"""
    attempt = 0
    while True:
        attempt += 1
        req = urllib.request.Request(url, data=body.encode("utf-8"), headers=headers, method="POST")
        try:
            with _trae_opener().open(req, timeout=timeout) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            transient = e.code == 429 or 500 <= e.code < 600
            if retry and transient and attempt < MAX_RETRY:
                log(f"  · 请求返回 {e.code}，退避重试（{attempt}/{MAX_RETRY}）")
                time.sleep(min(0.8 * (2 ** (attempt - 1)), 8.0))
                continue
            return e.code, text
        except Exception as e:
            if not retry or attempt >= MAX_RETRY:
                return -1, f"{type(e).__name__}: {e}"
            log(f"  · 请求异常，退避重试（{attempt}/{MAX_RETRY}）")
            time.sleep(min(0.8 * (2 ** (attempt - 1)), 8.0))


# ------------------------------------------------------------------ Token 可用性

def refresh_removed_hint() -> str:
    """统一的「该怎么办」文案：续期能力已移除，只能人工换 token。"""
    return ("打开 Trae 客户端用一下（它会把新的 accessToken 写回 storage.json），"
            "再运行 python checkin.py --print-token trae 取新值更新 TRAE_ACCESS_TOKEN")


def token_usable(acc: dict) -> bool:
    """只判断 accessToken 是否还在有效期内，不发起任何续期请求。

    这里刻意不续期：Trae 的 refreshToken 是轮换链，脚本用它换新会让客户端手里
    那条立即作废，客户端下次续期失败、要求重新登录。宁可让本轮失败并提示人工
    更新，也不去抢客户端的登录态。
    """
    token = str(acc.get("accessToken") or "").strip()
    if not token:
        log("  · 没有 accessToken（本脚本不用 refreshToken 续期：轮换链会顶掉客户端登录态）")
        return False
    exp = jwt_exp(token)
    if not exp:
        log("  · accessToken 不含过期时间，直接使用（失效时由服务端 401 判定）")
        return True
    left = exp - int(time.time())
    if left > 0:
        return True
    log(f"  · accessToken 已过期约 {max(1, abs(left) // 86400)} 天，本脚本不会自动续期")
    log(f"    → {refresh_removed_hint()}")
    return False


# ------------------------------------------------------------------ 签到

def device_identity() -> tuple[str, str]:
    """设备类型与系统版本，用于 x-device-type / x-os-version 请求头。

    默认跟随当前平台。但云端 runner 是 Linux，而设备号来自 Windows 客户端，
    「Windows 注册的号 + Linux 系统头」在服务端看是自相矛盾的，可能因此不认这台
    设备（表现仍是 9074），所以 CI 下默认按 Windows 客户端填写。两种环境都可以
    用 TRAE_DEVICE_TYPE / TRAE_OS_VERSION 覆盖成真实值。
    """
    dtype = os.getenv("TRAE_DEVICE_TYPE", "").strip()
    osver = os.getenv("TRAE_OS_VERSION", "").strip()
    if is_ci():
        return dtype or "Windows", osver or "10.0.19045"
    return (dtype or platform.system() or "Windows",
            osver or platform.version() or "10.0.19045")


def headers_for(acc: dict) -> dict:
    headers = {
        "Authorization": "Cloud-IDE-JWT " + acc["accessToken"],
        "X-User-Region": "CN",
        "User-Agent": UA,
        "Content-Type": "application/json",
        "Accept": "*/*",
    }
    did = str(acc.get("deviceId") or "").strip()
    if did:
        headers["x-device-id"] = did          # 只能发小写这一个头
    dtype, osver = device_identity()
    headers["x-device-type"] = dtype
    headers["x-os-version"] = osver
    headers["x-app-version"] = IDE_VERSION
    return headers


def status_of(acc: dict):
    status, text = post_json(EP_STATUS, headers_for(acc))
    try:
        data = json.loads(text)
    except Exception:
        return {"ok": None, "code": -1, "http": status, "raw": text[:120]}
    if isinstance(data.get("data"), dict) and "checked_in" not in data:
        data = dict(data, **data["data"])
    code = data.get("code", -1)
    if status < 0 or status >= 400:
        return {"ok": None, "code": code, "http": status, "raw": text[:120]}
    credits = data.get("credits")
    if not isinstance(credits, (int, float)) or credits <= 0:
        credits = data.get("extra_credits")
    return {"ok": bool(data.get("checked_in", False)), "code": code, "http": status,
            "credits": credits if isinstance(credits, (int, float)) else None,
            "enable": data.get("enable"), "raw": text[:120]}


def claim_once(acc: dict):
    status, text = post_json(EP_CLAIM, headers_for(acc))
    try:
        data = json.loads(text)
    except Exception:
        return status, -1, text[:120], None
    points = (data.get("data") or {}).get("points") if isinstance(data.get("data"), dict) else None
    return status, data.get("code", -1), data.get("message") or text[:120], points


def device_id_for(acc: dict, local: dict | None) -> str:
    """只返回真实设备号，读不到就返回空串。

    服务端按 x-device-id 记录「这台设备今天签过没」，所以必须是客户端注册过的号；
    编一个数字没有任何好处，只会让服务端把它当成一台陌生设备。读不到时宁可
    报错让人去配，也不发一个来源不明的号码。

    多个来源都给得出号码且互不相同时，以传入的 acc 为准（保持原优先级），但会
    打一行警告：本地跑通常应该让 TRAE_DEVICE_ID 留空，用 storage.json 里的真号，
    否则换机后残留的旧号会静静顶掉真实设备号，症状是 9074/20405 而日志看不出原因。
    """
    acc_did = str(acc.get("deviceId") or "").strip()
    local_did = str((local or {}).get("deviceId") or "").strip()
    env_did = os.getenv("TRAE_DEVICE_ID", "").strip()
    chosen = ""
    for value in (acc_did, local_did, env_did):
        if valid_device_id(value):
            chosen = str(value).strip()
            break
    others = sorted({v.strip() for v in (acc_did, local_did, env_did)
                     if valid_device_id(v) and v.strip() != chosen})
    if chosen and others:
        log(f"  [!] 设备号有多个来源且不一致：采用 {mask_device_id(chosen)}，"
            f"忽略 {', '.join(mask_device_id(v) for v in others)}")
        log("     本地运行建议不设 TRAE_DEVICE_ID，直接用 storage.json 里的本机设备号")
    return chosen


def cooldown_left(key: str, state: dict) -> int:
    try:
        until = datetime.strptime(state["cooldown"][key], "%Y-%m-%d %H:%M").replace(
            tzinfo=BJ_TZ).timestamp()
        return max(0, int(until - time.time()))
    except Exception:
        return 0


def set_cooldown(key: str, state: dict, minutes: int) -> None:
    state["cooldown"][key] = datetime.fromtimestamp(
        time.time() + minutes * 60, BJ_TZ).strftime("%Y-%m-%d %H:%M")
    _save_json(STATE_FILE, state)


def run_one(acc: dict, local: dict | None, state: dict, force: bool = False,
            status_only: bool = False) -> dict:
    name = str(acc.get("name") or acc.get("uid") or "账号")
    uid = _account_uid(acc) or str(acc.get("uid") or "").strip() or name
    key = uid
    result = {"name": name, "uid": uid, "status": "失败", "detail": ""}

    left = cooldown_left(key, state)
    if left and not force and not status_only:
        result.update(status="待补签", detail=f"冷却中，剩余 {max(1, left // 60)} 分钟，下一轮自动补签")
        return result
    if not force and not status_only and key in state["done"]:
        cached = state["done"][key]
        result.update(status=cached.get("status", "已签到"),
                      detail=(cached.get("detail") or "今日已签到") + "（当日状态文件，未发请求）")
        return result

    did = device_id_for(acc, local)
    if not did:
        result.update(status="缺少设备号",
                      detail="未读到客户端真实设备号。服务端按设备维度记录签到，必须用注册过的号："
                             "请在 Trae 客户端登录一次，或设置 TRAE_DEVICE_ID")
        return result
    acc["deviceId"] = did
    log(f"  · 账号 {name}  设备号 {mask_device_id(did)}")
    if not token_usable(acc):
        result.update(status="凭证失效", detail="accessToken 不可用（本脚本不续期）— " + refresh_removed_hint())
        return result

    info = status_of(acc)
    if info["ok"] is None:
        if info.get("http") in (401, 403) or info["code"] in AUTH_FAIL_CODES:
            result.update(status="鉴权失败",
                          detail=f"token 被服务端拒绝（HTTP {info['http']} code={info['code']}）— "
                                 + refresh_removed_hint())
        else:
            result.update(status="待重试", detail=f"状态查询未完成：{info['raw']}")
        return result
    if status_only:
        result.update(status="今日已签" if info["ok"] else "今日未签",
                      detail=f"积分 {info.get('credits', '-')}（只读查询）")
        return result
    if info["ok"]:
        result.update(status="已签到", detail=f"今日已签过，积分 {info.get('credits', '-')}")
        state["done"][key] = result | {"at": today()}
        _save_json(STATE_FILE, state)
        return result
    if info["code"] in AUTH_FAIL_CODES or info.get("http") in (401, 403):
        result.update(status="鉴权失败", detail="token 无效 — " + refresh_removed_hint())
        return result
    if info.get("enable") is False:
        result.update(status="未开放", detail="服务端返回 enable=false，未开放签到")
        state["done"][key] = result | {"at": today()}
        _save_json(STATE_FILE, state)
        return result

    http, code, message, points = claim_once(acc)

    if code == 0:
        after = status_of(acc)
        if after["ok"] is not True:
            result.update(status="待确认", detail=f"claim 返回成功但回查未确认（{after['raw']}），下轮重试")
            set_cooldown(key, state, _env_int("TRAE_COOLDOWN_MIN", 30, minimum=1))
            return result
        result.update(status="签到成功",
                      detail=f"本次 +{points if points is not None else info.get('credits', '?')} 积分，"
                             f"当前 {after.get('credits', '-')}")
    elif code in ALREADY_CODES:
        result.update(status="已签到", detail=f"今日已签到（服务端 code={code}）")
    elif code in AUTH_FAIL_CODES or http in (401, 403):
        result.update(status="鉴权失败",
                      detail=f"领取被服务端拒绝（HTTP {http} code={code}）— " + refresh_removed_hint())
    elif code == RATE_CODE or http in RATE_HTTP:
        minutes = _env_int("TRAE_COOLDOWN_MIN", 30, minimum=1)
        set_cooldown(key, state, minutes)
        reason = ("9074（服务端繁忙/限流，窗口过了就能领）" if code == RATE_CODE else f"HTTP {http}")
        result.update(status="待补签", detail=f"{reason}，已冷却 {minutes} 分钟，下一轮自动补签")
    elif http < 0 or code < 0:
        # 网络异常/超时：按设计内降级处理，交给下一轮 cron 补签，不记硬失败
        minutes = _env_int("TRAE_COOLDOWN_MIN", 30, minimum=1)
        set_cooldown(key, state, minutes)
        result.update(status="待补签", detail=f"领取请求未送达（网络异常），已冷却 {minutes} 分钟，下一轮自动补签")
    else:
        result.update(status="失败", detail=f"code={code}: {message}（HTTP {http}）")

    if result["status"] in ("签到成功", "已签到"):
        state["done"][key] = result | {"at": today()}
        _save_json(STATE_FILE, state)
    return result


# ------------------------------------------------------------------ 账号来源

def env_account() -> dict | None:
    """单账号环境变量凭证。

    `TRAE_REFRESH_TOKEN` 仍会被读进来，但只用于「你是不是只配了它」的诊断，
    不参与续期、不会被发到任何接口（脚本已不具备续期能力）。
    """
    refresh_token = os.getenv("TRAE_REFRESH_TOKEN", "").strip()
    access_token = os.getenv("TRAE_ACCESS_TOKEN", "").strip()
    if not (refresh_token or access_token):
        return None
    return {"accessToken": access_token, "refreshToken": refresh_token,
            "uid": os.getenv("TRAE_UID", "").strip(),
            "name": os.getenv("TRAE_NAME", "环境变量账号").strip(),
            "deviceId": os.getenv("TRAE_DEVICE_ID", "").strip(), "_local": False}


def pick_account(local: dict | None):
    """决定用哪份凭证，返回 (acc, 来源说明)。

    优先级：环境变量 > 本机 storage.json。云端只认环境变量 Secrets，
    绝不回落本地文件；本地不存任何 token 副本。
    """
    env = env_account()
    if env:
        return env, "环境变量 Secrets"
    if is_ci():
        return None, ""
    if local:
        return local, f"本机 {local['_source']}"
    return None, ""


def credential_problem(acc: dict) -> str | None:
    """一眼能看出的凭证配置错误，提前失败，不白跑一轮。

    脚本不续期，所以 refreshToken 不参与判定；只有它而没有 accessToken 时
    给出明确指引，而不是让请求白跑一次再 401。
    """
    at = str(acc.get("accessToken") or "").strip()
    rt = str(acc.get("refreshToken") or "").strip()
    if not at:
        if rt:
            return ("只配了 refreshToken，没有 accessToken。本脚本已不再续期"
                    "（续期会顶掉客户端登录态）——" + refresh_removed_hint())
        return "缺少 accessToken"
    if not at.startswith("eyJ"):
        if rt.startswith("eyJ"):
            return "两个值填反了：accessToken 位置放的是 refreshToken，refreshToken 位置放的是 JWT"
        if "=." in at:
            return "TRAE_ACCESS_TOKEN 填成了 refreshToken（形如 xxx=.123456），请改填 accessToken"
        return "accessToken 不是 JWT（应以 eyJ 开头），请确认取的是 accessToken"
    return None


# ========================= Qoder 签到模块（本地 / 云端均可 + PAT） =========================
# 设计边界：
#   1. 只要 QODER_PAT 非空即可运行：本地读当前环境变量，云端读 GitHub Secret。
#   2. 唯一凭据是 PAT（pt- 开头），不接受刷新令牌、Cookie、密码或本机客户端登录态。
#   3. PAT 每轮只换短期任务令牌并留在内存，刷新令牌字段直接丢弃；不写任何状态或缓存。
#   4. 只自动领取“每日签到 Credits”，不领 Pro 福利、兑换券或限定模型权益。
#   5. 接口为非官方活动接口；结构变化时明确失败，不静默领取未知活动。
#   6. 北京时间 10:00 前不发 Qoder 请求；跨日复用的 CLAIMED 行用幂等 claim + 额度回读复核。

QODER_REGION = "cn"
QODER_BASES = {"cn": "https://openapi.qoder.com.cn"}
QODER_HOSTS = {"openapi.qoder.com.cn"}
QODER_EXCHANGE_PATH = "/api/v1/jobToken/exchange"
QODER_CAMPAIGNS_PATH = "/sash/api/v1/me/campaigns"
QODER_CLAIM_PATH = "/sash/api/v1/me/campaigns/%s/claim"
QODER_QUOTA_PATH = "/api/v2/quota/usage"
QODER_DAILY_RESET_HOUR = 10  # 每日奖励实例在北京时间 10:00 切换
QODER_QUOTA_SETTLE_SEC = 2
QODER_TIMEOUT = 30
QODER_MAX_RETRY = 3
QODER_MAX_BODY = 1000000
QODER_OK_STATUS = ("签到成功", "今日已领")
QODER_NEUTRAL_STATUS = ("暂无可领", "未开放", "待确认", "名额已发完",
                        "同人已领", "未满足条件", "风控受限", "今日可领")

_QODER_OPENER = None


class QoderFailure(RuntimeError):
    """Qoder 模块的可预期失败；detail 必须已脱敏，不含任何凭据。"""

    def __init__(self, status: str, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


class QoderAuthExpired(QoderFailure):
    """短期任务令牌被拒绝，调用方可用 PAT 重换一次。"""

    def __init__(self, detail: str = "任务令牌被服务端拒绝"):
        super().__init__("鉴权失败", detail)


class _QoderNoRedirect(urllib.request.HTTPRedirectHandler):
    """拒绝所有重定向，避免 Authorization 被带往未授权主机。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _qoder_result(state: str, status: str, detail: str = "") -> dict:
    return {"state": state, "status": status, "detail": detail}


def _qoder_before_reset() -> bool:
    """每日奖励实例北京时间 10:00 才切换；此前请求只会命中上一轮。"""
    return datetime.now(BJ_TZ).hour < QODER_DAILY_RESET_HOUR


def _qoder_opener():
    global _QODER_OPENER
    if _QODER_OPENER is None:
        _QODER_OPENER = urllib.request.build_opener(_QoderNoRedirect())
    return _QODER_OPENER


def _qoder_safe_text(value, secrets=()) -> str:
    """错误信息落日志前二次脱敏，防止服务端把凭据原样回显。"""
    text = str(value or "")
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    text = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+", "Bearer ***", text)
    text = re.sub(r"(?i)\b(?:pt|jt|jrt|dt|drt)-[A-Za-z0-9._~+/=-]+", "[redacted]", text)
    return re.sub(r"\s+", " ", text).strip()[:160]


def _qoder_json(raw: str):
    if not raw or not raw.strip():
        return {}
    try:
        return json.loads(raw)
    except ValueError:
        return None


def _qoder_http(method: str, url: str, headers: dict | None = None,
                payload=None, retry: bool = True):
    """Qoder 专用请求：只允许官方主机，不跟重定向，不打印请求/响应体。

    POST 的 payload=None 表示空请求体；429/5xx/网络异常做有限退避，4xx 不重试。
    """
    parts = urllib.parse.urlsplit(url)
    if (parts.scheme != "https" or parts.hostname not in QODER_HOSTS
            or parts.port not in (None, 443) or parts.username or parts.password):
        raise QoderFailure("运行失败", "拒绝访问非 Qoder 官方主机")
    body = None
    if method == "POST":
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
    hdrs = {"Accept": "application/json", "User-Agent": "Qoder"}
    if headers:
        hdrs.update(headers)
    attempt = 0
    while True:
        attempt += 1
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
        try:
            with _qoder_opener().open(req, timeout=QODER_TIMEOUT) as resp:
                raw = resp.read(QODER_MAX_BODY).decode("utf-8", "replace")
                return resp.status, _qoder_json(raw)
        except urllib.error.HTTPError as e:
            raw = ""
            try:
                raw = e.read(QODER_MAX_BODY).decode("utf-8", "replace")
            except Exception:
                pass
            transient = e.code == 429 or 500 <= e.code < 600
            if retry and transient and attempt < QODER_MAX_RETRY:
                log(f"  · Qoder 请求返回 HTTP {e.code}，退避重试（{attempt}/{QODER_MAX_RETRY}）")
                time.sleep(min(0.8 * (2 ** (attempt - 1)), 8.0))
                continue
            return e.code, _qoder_json(raw)
        except Exception as e:
            if not retry or attempt >= QODER_MAX_RETRY:
                return CODE_NO_NETWORK, {"error": type(e).__name__}
            log(f"  · Qoder 请求异常（{type(e).__name__}），退避重试（{attempt}/{QODER_MAX_RETRY}）")
            time.sleep(min(0.8 * (2 ** (attempt - 1)), 8.0))


def _qoder_layers(payload) -> list:
    layers = [payload]
    if isinstance(payload, dict) and isinstance(payload.get("data"), dict):
        layers.append(payload["data"])
    return layers


def _qoder_payload_code(payload) -> str:
    if isinstance(payload, dict):
        for layer in _qoder_layers(payload):
            for key in ("code", "Code"):
                value = layer.get(key)
                if value is not None and str(value).strip():
                    return str(value).strip()
    return ""


def _qoder_has_pricing_url(payload) -> bool:
    if isinstance(payload, dict):
        for layer in _qoder_layers(payload):
            if layer.get("pricingUrl"):
                return True
    return False


def _qoder_auth_signal(http: int, payload) -> bool:
    """401/403（非额度类）或已知会话失效码。额度类 403 不触发重换。"""
    if http == 401:
        return True
    code = _qoder_payload_code(payload)
    if code in ("105", "10019901001"):
        return True
    if http == 403:
        return not (code in ("110", "112") or _qoder_has_pricing_url(payload))
    return False


def _qoder_quota_denied(http: int, payload) -> bool:
    if http != 403:
        return False
    return _qoder_payload_code(payload) in ("110", "112") or _qoder_has_pricing_url(payload)


def _qoder_token_from(payload) -> str:
    """兼容换取接口的几种返回形态；只取任务令牌，不读取 refreshToken。"""
    if isinstance(payload, dict):
        for layer in _qoder_layers(payload):
            for key in ("accessToken", "access_token", "token", "jobToken", "job_token"):
                value = layer.get(key)
                if isinstance(value, str) and value.strip():
                    token = value.strip()
                    if not token.startswith("pt-"):
                        return token
    return ""


def _qoder_exchange_pat(pat: str, base: str) -> str:
    headers = {"Content-Type": "application/json", "User-Agent": "Qoder/1.1.47"}
    status, payload = 0, None
    for field in ("personal_token", "personal_access_token"):
        status, payload = _qoder_http(
            "POST", base + QODER_EXCHANGE_PATH, headers=headers, payload={field: pat})
        if status == 400 and field == "personal_token":
            continue
        break
    if 200 <= status < 300 and not _qoder_auth_signal(status, payload):
        token = _qoder_token_from(payload)
        if token:
            return token
        raise QoderFailure("运行失败", "PAT 换取响应缺少任务令牌字段（接口可能已变化）")
    if _qoder_auth_signal(status, payload) or status in (400, 401, 403):
        raise QoderFailure(
            "鉴权失败",
            f"PAT 无效、已过期或与区域不匹配（HTTP {status}）— 请到 Qoder 控制台重新创建并更新 QODER_PAT")
    if status == CODE_NO_NETWORK:
        raise QoderFailure("运行失败", "PAT 换取失败：网络异常，重试耗尽")
    raise QoderFailure("运行失败", f"PAT 换取失败（HTTP {status}），重试耗尽或接口异常")


def _qoder_warn_pat_expiry() -> None:
    raw = (os.environ.get("QODER_PAT_EXPIRES_AT") or "").strip()
    if not raw:
        return
    try:
        expiry = datetime.strptime(raw[:10], "%Y-%m-%d").date()
    except ValueError:
        log("  [!] QODER_PAT_EXPIRES_AT 不是 YYYY-MM-DD，已忽略（不影响签到）")
        return
    days = (expiry - datetime.now(BJ_TZ).date()).days
    if days < 0:
        msg = f"Qoder PAT 记录的到期日 {expiry.isoformat()} 已过，可能因鉴权失败无法签到，请更新 QODER_PAT"
        log(f"  [!] {msg}")
        annotate("warning", msg)
    elif days <= warn_days():
        msg = f"Qoder PAT 记录的到期日为 {expiry.isoformat()}（还剩 {days} 天），请及时更新 QODER_PAT"
        log(f"  [!] {msg}")
        annotate("warning", msg)
    else:
        log(f"  · Qoder PAT 到期日 {expiry.isoformat()}（还剩 {days} 天）")


def _qoder_sash_headers(token: str, json_body: bool = False) -> dict:
    headers = {
        "Authorization": f"Bearer {token}",
        "Cosy-ClientType": "10",
        "Accept": "application/json",
        "Accept-Language": "zh-CN",
        "User-Agent": "Qoder",
    }
    if json_body:
        headers["Content-Type"] = "application/json"
    return headers


def _qoder_campaign_rows(payload):
    """从活动响应取列表；明确 showCampaign=false 视为空列表，其余无法识别返回 None。"""
    if not isinstance(payload, dict):
        return None
    for layer in _qoder_layers(payload):
        rows = layer.get("campaigns")
        if isinstance(rows, list):
            return rows
    for layer in _qoder_layers(payload):
        if layer.get("showCampaign") is False:
            return []
    return None


def _qoder_validate_rows(rows: list) -> str:
    """整表预检：缺 ID 或 ID 重复时不确认任何领取状态。"""
    seen = set()
    for row in rows:
        campaign_id = _qoder_campaign_id(row)
        if not isinstance(row, dict) or not campaign_id:
            return "活动清单格式异常（缺少 campaignId），未确认领取状态"
        if campaign_id in seen:
            return "活动清单存在重复 campaignId，未确认领取状态"
        seen.add(campaign_id)
    return ""


def _qoder_list_campaigns(base: str, token: str) -> list:
    status, payload = _qoder_http(
        "GET", base + QODER_CAMPAIGNS_PATH, headers=_qoder_sash_headers(token))
    if _qoder_auth_signal(status, payload):
        raise QoderAuthExpired()
    if _qoder_quota_denied(status, payload):
        raise QoderFailure("运行失败", "活动列表返回额度或计费限制（HTTP 403），非登录失效")
    if 300 <= status < 400:
        raise QoderFailure("运行失败", f"活动列表请求被重定向（HTTP {status}），已拒绝")
    if status == CODE_NO_NETWORK:
        raise QoderFailure("运行失败", "活动列表请求失败：网络异常，重试耗尽")
    if not (200 <= status < 300):
        raise QoderFailure("运行失败", f"活动列表请求失败（HTTP {status}），重试耗尽或接口异常")
    rows = _qoder_campaign_rows(payload)
    if rows is None:
        raise QoderFailure("运行失败", "活动列表响应格式无法识别（接口可能已变化）")
    problem = _qoder_validate_rows(rows)
    if problem:
        raise QoderFailure("运行失败", problem)
    return rows


def _qoder_quota_total(base: str, token: str) -> float | None:
    """尽力回读账户剩余总额度；任何失败返回 None，不把额度查询失败当登录失效。"""
    try:
        status, payload = _qoder_http(
            "GET", base + QODER_QUOTA_PATH, headers=_qoder_sash_headers(token), retry=False)
    except Exception:
        return None
    if not 200 <= status < 300 or not isinstance(payload, dict):
        return None
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    if not isinstance(data, dict):
        return None
    total, seen = 0.0, False
    pools = [data.get("userQuota"), data.get("addOnQuota"), data.get("orgResourcePackage")]
    dedicated = data.get("dedicatedResourcePackages")
    if isinstance(dedicated, list):
        pools.extend(dedicated)
    for pool in pools:
        if isinstance(pool, dict) and pool.get("remaining") is not None:
            value = _qoder_number(pool.get("remaining"))
            if value is not None:
                total += value
                seen = True
    return total if seen else None


def _qoder_campaign_id(row) -> str:
    if not isinstance(row, dict):
        return ""
    for key in ("campaignId", "id"):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
    return ""


def _qoder_campaign_title(row) -> str:
    if not isinstance(row, dict):
        return ""
    benefit = row.get("benefit") if isinstance(row.get("benefit"), dict) else {}
    for source in (row, benefit):
        for key in ("campaignTitle", "title", "campaignName", "name"):
            value = source.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def _qoder_number(value) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if number == number and abs(number) != float("inf") else None


def _qoder_time_ms(value) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    number = _qoder_number(value)
    if number is not None:
        if number <= 0:
            return None
        return int(number * 1000) if number < 100000000000 else int(number)
    text = str(value).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (OverflowError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=BJ_TZ)
    try:
        return int(parsed.timestamp() * 1000)
    except (OverflowError, OSError, ValueError):
        return None


def _qoder_scope_is_limited(benefit: dict) -> bool:
    scope = benefit.get("modelScope") if isinstance(benefit, dict) else None
    if scope is None or scope == {} or scope == []:
        return False
    if isinstance(scope, dict):
        series = scope.get("modelSeries")
        if isinstance(series, dict) and series.get("key") == "ALL_MODELS":
            return False
    return True


def _qoder_campaign_is_daily(row) -> bool:
    """只认每日签到 Credits；标题、模型范围与有效期共同约束，避免误领其他福利。"""
    if not isinstance(row, dict):
        return False
    benefit = row.get("benefit")
    if not (row.get("actionType") == "CLAIM_BENEFIT"
            and isinstance(benefit, dict) and benefit.get("kind") == "CREDITS"
            and _qoder_campaign_id(row)):
        return False
    title = _qoder_campaign_title(row).lower()
    if _qoder_scope_is_limited(benefit) or "sonus" in title or "sota" in title:
        return False
    if "pro" in title and ("升级" in title or "upgrade" in title):
        return False
    if any(word in title for word in ("每日", "每天", "daily", "every day")):
        return True
    start = _qoder_time_ms(row.get("startAt") or row.get("beginAt"))
    end = _qoder_time_ms(row.get("endAt"))
    validity = benefit.get("validity")
    return (start is not None and end is not None
            and start < end <= start + 86400000
            and _qoder_number(benefit.get("amount")) == 100.0
            and isinstance(validity, dict)
            and _qoder_number(validity.get("days")) == 30.0)


def _qoder_campaign_active(row, now_ms: int) -> bool:
    if not isinstance(row, dict):
        return False
    start = _qoder_time_ms(row.get("startAt") or row.get("beginAt"))
    end = _qoder_time_ms(row.get("endAt"))
    if start is not None and start > now_ms:
        return False
    if end is not None and end <= now_ms:
        return False
    return True


def _qoder_campaign_status(row) -> str:
    if not isinstance(row, dict):
        return ""
    return str(row.get("claimStatus") or "").strip().upper()


def _qoder_fmt_amount(value) -> str:
    number = _qoder_number(value)
    if number is None or number <= 0:
        return ""
    return str(int(number)) if number.is_integer() else f"{number:.2f}"


def _qoder_claim_verdict(http: int, payload) -> dict:
    """把领取响应归一为 success/already/blocked/out_of_stock/not_active/ineligible/risk/error。"""
    if not isinstance(payload, dict):
        payload = {}
    data = payload.get("data")
    body = data if isinstance(data, dict) else payload

    def first_text(*keys) -> str:
        for layer in (body, payload):
            for key in keys:
                value = layer.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
        return ""

    status = first_text("status").upper()
    failure = first_text("failureCode", "errorCode").upper()
    result = first_text("result").upper()
    message = first_text("message", "msg")
    replayed = body.get("replayed") is True or payload.get("replayed") is True
    if "ALREADY" in result or "REPLAYED" in result:
        return {"kind": "already", "detail": "活动已领取"}
    if http == 409:
        if "ALREADY" in failure or "REPLAYED" in failure or replayed:
            return {"kind": "already", "detail": "活动已领取"}
        return {"kind": "error", "detail": message or f"HTTP 409 {failure or '领取冲突'}"}
    if status in ("CLAIMED", "GRANTED", "SUCCESS"):
        if replayed:
            return {"kind": "already", "detail": "服务端幂等重放，未重复发放"}
        benefit = body.get("benefit") if isinstance(body.get("benefit"), dict) else {}
        amount = _qoder_number(benefit.get("amount"))
        if amount is None:
            outer = payload.get("benefit") if isinstance(payload.get("benefit"), dict) else {}
            amount = _qoder_number(outer.get("amount"))
        return {"kind": "success", "amount": amount, "detail": message or "领取成功"}
    if status == "BLOCKED" or failure == "SAME_PERSON_ALREADY_CLAIMED":
        return {"kind": "blocked", "detail": message or "同一设备身份下其他账号今日已领取"}
    if failure == "REDEMPTION_CODE_OUT_OF_STOCK":
        return {"kind": "out_of_stock", "detail": "今日名额已发完"}
    if failure == "CAMPAIGN_NOT_ACTIVE":
        return {"kind": "not_active", "detail": "活动尚未开放或已结束"}
    if failure == "ACHIEVEMENT_NOT_COMPLETED":
        return {"kind": "ineligible", "detail": "活动条件尚未完成"}
    if failure in ("RISK_BLOCKED", "RISK_DEPENDENCY_UNAVAILABLE"):
        return {"kind": "risk", "detail": failure}
    if message:
        return {"kind": "error", "detail": message}
    return {"kind": "error", "detail": f"HTTP {http} 未确认领取成功"}


def _qoder_claim(base: str, token: str, campaign_id: str, pat: str = "") -> dict:
    url = base + QODER_CLAIM_PATH % urllib.parse.quote(campaign_id, safe="")
    status, payload = _qoder_http(
        "POST", url, headers=_qoder_sash_headers(token, json_body=True), payload=None)
    if _qoder_auth_signal(status, payload):
        raise QoderAuthExpired()
    if _qoder_quota_denied(status, payload):
        raise QoderFailure("运行失败", "领取接口返回额度或计费限制（HTTP 403），非登录失效")
    if 300 <= status < 400:
        raise QoderFailure("运行失败", f"领取请求被重定向（HTTP {status}），已拒绝")
    if status == CODE_NO_NETWORK or status == 429 or 500 <= status < 600:
        return {"kind": "transient", "detail": f"HTTP {status}" if status > 0 else "网络异常"}
    verdict = _qoder_claim_verdict(status, payload)
    if verdict.get("detail") and verdict["kind"] == "error":
        verdict["detail"] = _qoder_safe_text(verdict["detail"], (pat, token))
    return verdict


def _qoder_list_with_auth_retry(pat: str, base: str, token: str) -> tuple[list, str]:
    try:
        return _qoder_list_campaigns(base, token), token
    except QoderAuthExpired:
        log("  · Qoder 任务令牌被拒绝，用 PAT 重新换取一次（仅内存）…")
        fresh = _qoder_exchange_pat(pat, base)
        try:
            return _qoder_list_campaigns(base, fresh), fresh
        except QoderAuthExpired as e:
            raise QoderFailure(
                "鉴权失败", "重新换取后活动列表仍被拒绝：PAT 无效、过期或区域不匹配 — 请更新 QODER_PAT") from e


def _qoder_claim_with_auth_retry(pat: str, base: str, token: str, campaign_id: str) -> tuple[dict, str]:
    try:
        return _qoder_claim(base, token, campaign_id, pat), token
    except QoderAuthExpired:
        log("  · Qoder 任务令牌被拒绝，用 PAT 重新换取一次（仅内存）…")
        fresh = _qoder_exchange_pat(pat, base)
        try:
            return _qoder_claim(base, fresh, campaign_id, pat), fresh
        except QoderAuthExpired as e:
            raise QoderFailure(
                "鉴权失败", "重新换取后领取仍被拒绝：PAT 无效、过期或区域不匹配 — 请更新 QODER_PAT") from e


def _qoder_has_claimed(rows: list, campaign_id: str) -> bool:
    """回查只认本次领取的同一个活动，避免把历史活动行当成今天的成功依据。"""
    return any(_qoder_campaign_is_daily(row)
               and _qoder_campaign_id(row) == campaign_id
               and _qoder_campaign_status(row) == "CLAIMED"
               for row in rows)


def _qoder_finish_claim(pat: str, base: str, token: str, campaign_id: str,
                        pre_state: str, verdict: dict, before_quota: float | None):
    """归一 claim 结果并做到账确认，返回 (result, token)。"""
    kind = verdict.get("kind")
    if kind == "already":
        return _qoder_result("pass", "今日已领", "服务端返回已领取或幂等重放，未重复发放"), token
    if kind == "blocked":
        return _qoder_result("neutral", "同人已领",
                             "同一设备身份下其他账号今日已领取；本账号未领取，不重试"), token
    if kind == "out_of_stock":
        return _qoder_result("neutral", "名额已发完", "今日名额已发完，等待下一轮 cron"), token
    if kind == "not_active":
        return _qoder_result("neutral", "未开放", "活动尚未开放或已结束，等待下一轮 cron"), token
    if kind == "ineligible":
        return _qoder_result("neutral", "未满足条件", "活动条件尚未完成，不会自动代办"), token
    if kind == "risk":
        return _qoder_result("neutral", "风控受限",
                             "服务端风控拒绝，未领取；不伪造设备身份或绕过限制"), token
    if kind == "error":
        return _qoder_result(
            "fail", "运行失败",
            "领取接口异常：" + _qoder_safe_text(verdict.get("detail"), (pat, token))), token
    if kind == "transient":
        try:
            fresh, token = _qoder_list_with_auth_retry(pat, base, token)
        except QoderFailure as e:
            return _qoder_result(
                "neutral", "待确认",
                f"领取结果未确认（{_qoder_safe_text(verdict.get('detail'), (pat, token))}），"
                f"回查失败：{e.detail}；下一轮 cron 确认"), token
        # 只有原本显示可领的活动才能用 CLAIMED 回查证明本次领取；
        # 跨日复用的旧 CLAIMED 行即使重发失败也会继续显示 CLAIMED，不能作为依据。
        if pre_state == "claimable" and _qoder_has_claimed(fresh, campaign_id):
            return _qoder_result("pass", "签到成功", "领取响应异常但回查已确认领取每日签到"), token
        return _qoder_result("neutral", "待确认",
                             "领取结果未确认（网络或服务端异常），下一轮 cron 回查"), token
    if kind != "success":
        return _qoder_result("fail", "运行失败", "领取接口返回未识别结果（接口可能已变化）"), token

    amount_text = _qoder_fmt_amount(verdict.get("amount"))
    reward = f" +{amount_text} Credits" if amount_text else "奖励"
    if before_quota is not None:
        time.sleep(QODER_QUOTA_SETTLE_SEC)
        after_quota = _qoder_quota_total(base, token)
        if after_quota is not None:
            if after_quota > before_quota:
                delta_text = _qoder_fmt_amount(after_quota - before_quota)
                if not amount_text and delta_text:
                    reward = f" +{delta_text} Credits"
                extra = f" +{delta_text}" if delta_text else ""
                return _qoder_result(
                    "pass", "签到成功",
                    f"已领取每日签到{reward}（额度回读已确认{extra}）"), token
            before_text = _qoder_fmt_amount(before_quota) or "0"
            after_text = _qoder_fmt_amount(after_quota) or "0"
            return _qoder_result(
                "neutral", "待确认",
                f"领取已受理，但额度回读未增加（{before_text} → {after_text}）；下一轮 cron 确认"), token
    if pre_state == "claimable":
        try:
            fresh, token = _qoder_list_with_auth_retry(pat, base, token)
        except QoderFailure as e:
            return _qoder_result(
                "neutral", "待确认",
                f"领取已受理，但回查未完成：{e.detail}；下一轮 cron 确认"), token
        if _qoder_has_claimed(fresh, campaign_id):
            return _qoder_result("pass", "签到成功",
                                 f"已领取每日签到{reward}（回查已确认）"), token
        return _qoder_result("neutral", "待确认",
                             "领取已受理，但回查未显示已领取；下一轮 cron 确认"), token
    return _qoder_result(
        "neutral", "待确认",
        "领取已受理，但额度回读不可用，无法确认本次到账；下一轮 cron 确认"), token


def run_qoder(status_only: bool = False) -> dict:
    """执行 Qoder 签到，返回 {state, status, detail}。

    本地与 GitHub Actions 均可运行：只要 QODER_PAT 非空即联网；未配置则返回 skip。
    不读取本机 Qoder 客户端登录态，不写任何 Qoder 文件。
    state：pass=已领取并确认 / neutral=未领取或待确认 / fail=明确失败 / skip=未运行。
    """
    pat = (os.environ.get("QODER_PAT") or "").strip()
    if not pat:
        if is_ci():
            log("  Qoder 未配置 QODER_PAT（Secret），跳过且不影响 WorkBuddy / Trae")
        else:
            log("  Qoder 未配置 QODER_PAT（环境变量），跳过且不影响 WorkBuddy / Trae；"
                "本地可在当前终端临时设置后重跑")
        return _qoder_result("skip", "未配置")
    log("=" * 58)
    log("  Qoder 每日自动签到（" + ("云端 Secrets" if is_ci() else "本地环境变量")
        + "，PAT 换短期任务令牌）")
    log("=" * 58)

    region = (os.environ.get("QODER_REGION") or "").strip().lower() or QODER_REGION
    if region not in QODER_BASES:
        log(f"  [!] QODER_REGION={_qoder_safe_text(region, (pat,))} 暂未启用，当前仅支持 cn；未发送任何请求")
        return _qoder_result("fail", "运行失败", "QODER_REGION 当前仅支持 cn，未发送请求")
    base = QODER_BASES[region]
    if not pat.startswith("pt-"):
        log("  [x] QODER_PAT 格式无效：应为 pt- 开头的个人访问令牌")
        return _qoder_result("fail", "鉴权失败", "QODER_PAT 应以 pt- 开头，请填写 PAT 而非 Access/Refresh Token")
    _qoder_warn_pat_expiry()
    if _qoder_before_reset():
        log("  · 北京时间 10:00 前不发送 Qoder 请求（当前仍属上一轮奖励实例）")
        return _qoder_result(
            "neutral", "未开放",
            "每日奖励实例北京时间 10:00 才刷新，当前未发送请求；请在 10:05 后重跑")

    try:
        token = _qoder_exchange_pat(pat, base)
        log("  · PAT 已换取短期任务令牌（仅内存，不保存）")
        rows, token = _qoder_list_with_auth_retry(pat, base, token)
        log(f"  · 活动列表：{len(rows)} 项")
        now = int(time.time() * 1000)
        daily = [row for row in rows if _qoder_campaign_is_daily(row)]
        active = [row for row in daily if _qoder_campaign_active(row, now)]
        active_claimed = [row for row in active if _qoder_campaign_status(row) == "CLAIMED"]
        active_claimable = [row for row in active if _qoder_campaign_status(row) == "CLAIMABLE"]

        # 同时存在 CLAIMABLE 与 CLAIMED 时优先可领行；跨日复用的 CLAIMED 行
        # 不能直接判“今日已领”，需重发一次幂等 claim，由 replayed 裁决。
        if len(active_claimable) > 1:
            return _qoder_result("neutral", "待确认",
                                 f"发现 {len(active_claimable)} 个可领的每日签到候选，未自动领取，请人工确认")
        target = None
        pre_state = ""
        if len(active_claimable) == 1:
            target, pre_state = active_claimable[0], "claimable"
        elif len(active_claimed) == 1:
            target, pre_state = active_claimed[0], "claimed"
        elif len(active_claimed) > 1:
            return _qoder_result("neutral", "待确认",
                                 f"发现 {len(active_claimed)} 个已领取的每日签到候选，未自动复核，请人工确认")
        elif active:
            return _qoder_result("neutral", "待确认", "每日签到活动状态无法识别（接口可能已变化）")

        if target is not None:
            campaign_id = _qoder_campaign_id(target)
            if status_only:
                if pre_state == "claimable":
                    return _qoder_result("neutral", "今日可领", "活动列表显示可领（只读查询，未领取）")
                return _qoder_result(
                    "neutral", "待确认",
                    "活动行显示已领取，但可能是跨日批次的历史状态；只读查询不发幂等领取，无法确认今日是否已领")
            before_quota = _qoder_quota_total(base, token)
            verdict, token = _qoder_claim_with_auth_retry(pat, base, token, campaign_id)
            result, token = _qoder_finish_claim(
                pat, base, token, campaign_id, pre_state, verdict, before_quota)
            return result

        future = any((_qoder_time_ms(row.get("startAt") or row.get("beginAt")) or 0) > now
                     for row in daily)
        if future:
            return _qoder_result("neutral", "未开放", "每日签到活动尚未开始，等待下一轮 cron")
        if daily:
            return _qoder_result("neutral", "暂无可领", "今日活动已结束或当前不可领取，下一轮 cron 再看")
        return _qoder_result("neutral", "暂无可领", "未发现每日签到活动（可能尚未下发或已结束）")

    except QoderFailure as e:
        return _qoder_result("fail", e.status, e.detail)


# ---------------------------------------------------------------- 汇总输出 / 通知

REPORT_ROWS: list[tuple[str, str, str]] = []


def add_report(item: str, status: str, detail: str = "") -> None:
    """记录一行汇总结论（只含脱敏后的状态与说明，不含任何 token）。"""
    REPORT_ROWS.append((item, str(status), str(detail)))


def _md_cell(value) -> str:
    text = str(value if value is not None else "").replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|").strip() or "-"


def _overall_headline(wb_ok: bool, tr_ok: bool, status_only: bool = False,
                      qoder: dict | None = None) -> str:
    done = "查询完成" if status_only else "成功"
    parts = [f"WorkBuddy {done if wb_ok else '运行失败'}",
             f"Trae {done if tr_ok else '运行失败'}"]
    if qoder is not None:
        if qoder.get("state") == "fail":
            parts.append("Qoder 运行失败")
        elif qoder.get("state") == "pass":
            parts.append(f"Qoder {done}")
        elif qoder.get("state") == "neutral":
            parts.append(f"Qoder {qoder.get('status') or '未领取'}")
        else:
            parts.append("Qoder 未运行")
    return "总结论：" + " ｜ ".join(parts)


def emit_summary(wb_ok: bool, tr_ok: bool, status_only: bool = False,
                 qoder: dict | None = None) -> None:
    """写 GitHub Step Summary，并在配置了 NOTIFY_WEBHOOK 时推送摘要。

    qoder 为 None（未配置 QODER_PAT 而跳过）时保持原有两平台输出；传入结果时追加一行。
    推送默认只在失败时发送；设 NOTIFY_ALWAYS=1 则每次都发。
    通知内容仅限状态与脱敏说明，不包含 token / uid / 设备号。
    """
    qoder_state = (qoder or {}).get("state")
    qoder_failed = qoder is not None and qoder_state == "fail"
    overall_ok = bool(wb_ok and tr_ok and not qoder_failed)
    headline = _overall_headline(wb_ok, tr_ok, status_only=status_only, qoder=qoder)
    if not overall_ok:
        result_label = "失败"
    elif qoder is not None and qoder_state == "neutral":
        result_label = "查询完成（Qoder 未领取）" if status_only else "部分完成（Qoder 未领取）"
    else:
        result_label = "成功"
    title = ("## WorkBuddy + Trae + Qoder 每日签到" if qoder is not None
             else "## WorkBuddy + Trae 每日签到")
    now = datetime.now(BJ_TZ).strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        title,
        "",
        f"- 时间：{now}（北京时间）",
        f"- 模式：{'云端 (Secrets)' if is_ci() else '本地'}",
        f"- 结果：{result_label}",
        f"- 结论：{headline}",
        "",
        "| 项目 | 状态 | 说明 |",
        "| --- | --- | --- |",
    ]
    for item, status, detail in REPORT_ROWS:
        lines.append(f"| {_md_cell(item)} | {_md_cell(status)} | {_md_cell(detail)} |")
    markdown = "\n".join(lines) + "\n"

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write(markdown + "\n")
        except Exception as e:
            log(f"[!] 写入 Step Summary 失败：{e}")

    webhook = os.environ.get("NOTIFY_WEBHOOK", "").strip()
    if webhook and (not overall_ok or _env_flag("NOTIFY_ALWAYS")):
        plain = [headline, f"时间：{now}（北京时间）"]
        plain += [f"{item}：{status}（{detail}）" if detail else f"{item}：{status}"
                  for item, status, detail in REPORT_ROWS]
        body = json.dumps({"text": "\n".join(plain)}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(webhook, data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5):
                pass
        except Exception as e:
            # 通知失败不影响签到结果与退出码
            log(f"[!] 通知推送失败（不影响签到结果）：{type(e).__name__}")


# ---------------------------------------------------------------- 主流程

def run_workbuddy(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    status_only = "--status" in argv

    log("步骤 1/3: 获取凭证...")
    creds = load_credentials()
    if not creds:
        add_report("WorkBuddy 签到", "失败", "未找到可用凭证")
        return 1
    headers = _build_headers(creds)
    warn_token_expiry("WorkBuddy", str(creds.get("access_token") or ""), "WORKBUDDY_ACCESS_TOKEN",
                      "本地执行 python checkin.py --print-token 刷新并取值")

    log("步骤 2/3: 签到领积分" + ("（只读查询，不领取）..." if status_only else "..."))
    checkin_ok, checkin = run_checkin(headers, status_only=status_only)
    if not checkin_ok and checkin.get("result") == "AUTH" and not is_ci():
        log("   · 认证失效，自动从本机登录态重新解密 token（仅内存）并重试一次…")
        fresh = local_workbuddy_creds()
        if fresh and fresh.get("access_token") and fresh["access_token"] != creds.get("access_token"):
            creds = fresh
            headers = _build_headers(creds)
            checkin_ok, checkin = run_checkin(headers, status_only=status_only)
        else:
            log("   · 本机登录态中的凭证与当前相同，需重新登录一次 WorkBuddy 以续期")
    log(f"  → {checkin['report']}")
    add_report("WorkBuddy 签到", "成功" if checkin_ok else "失败", checkin.get("report", ""))

    log("步骤 3/3: 猫猫旅行" + ("（只读查询，不领取不派出）..." if status_only else "..."))
    do_depart = (os.environ.get("WORKBUDDY_NO_DEPART", "").strip() not in ("1", "true", "yes")
                 and "--no-depart" not in argv)
    try:
        buddy = run_buddy(headers, do_depart=do_depart, status_only=status_only)
    except Exception as e:
        buddy = {"result": "ERROR", "report": f"猫猫模块异常（{type(e).__name__}: {e}）"}
    log(f"  → {buddy.get('report', '')}")
    add_report("猫猫旅行", buddy.get("result", ""), buddy.get("report", ""))

    log("-" * 56)
    verdict = ("只读查询完成" if status_only else "签到成功") if checkin_ok else "运行失败"
    log(f"结论：{verdict} ｜ 猫猫：{buddy.get('result')}")
    log(f"      签到：{checkin['report']}")
    log(f"      猫猫：{buddy.get('report', '')}")
    log("-" * 56)

    # 整体成败只看签到：猫猫失败不污染签到结论
    return 0 if checkin_ok else 1


def run_trae(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    force = "--force" in argv
    status_only = "--status" in argv
    log("=" * 58)
    log("  Trae 每日自动签到（" + ("云端 Secrets" if is_ci() else "本地直读登录态，无需打开客户端") + "）")
    log("=" * 58)

    local = None if is_ci() else local_account()
    acc, source = pick_account(local)
    if not acc:
        if is_ci():
            log("[x] 云端未配置 Trae Secrets（必选），Trae 签到无法执行：运行失败")
            add_report("Trae 签到", "失败", "云端未配置 Trae Secrets")
            return 1
        log("[x] 未找到任何可用凭证。请先在 Trae 客户端登录一次，"
            "再运行 python checkin.py --print-token trae 取 accessToken。")
        add_report("Trae 签到", "失败", "未找到任何可用凭证")
        return 1
    log(f"  凭证来源：{source}")
    if os.getenv("TRAE_REFRESH_TOKEN", "").strip():
        log("[!] TRAE_REFRESH_TOKEN 已不再使用：本脚本不续期（续期会轮换 refreshToken、"
            "让客户端下次要重新登录），可以删掉这个 Secret")
    if _env_flag("TRAE_USE_PROXY"):
        log("  网络：跟随系统代理（TRAE_USE_PROXY=1）")

    problem = credential_problem(acc)
    if problem:
        log(f"[x] 凭证无效：{problem}")
        add_report("Trae 签到", "失败", f"凭证无效：{problem}")
        return 1

    warn_token_expiry("Trae", str(acc.get("accessToken") or ""), "TRAE_ACCESS_TOKEN",
                      "打开 Trae 客户端换新后，运行 python checkin.py --print-token trae 取值")

    state = load_state()
    try:
        result = run_one(acc, local, state, force=force, status_only=status_only)
    except Exception as e:
        result = {"name": str(acc.get("name") or "账号"), "status": "异常",
                  "detail": f"{type(e).__name__}: {e}"}
    if not status_only and not force:
        # 即使本轮没签成功也落一份当日状态骨架：CI 用 actions/cache 缓存这个文件，
        # 文件不存在会让缓存保存这一步告警。
        _save_json(STATE_FILE, state)
    log("-" * 58)
    log(f"  [{result['status']}] {result['name']}：{result['detail']}")
    log("-" * 58)
    add_report("Trae 签到", result["status"], result.get("detail", ""))
    # 「待补签 / 待确认」是设计内的降级路径（交给下一轮 cron），不算运行失败
    ok = result["status"] in TRAE_OK_STATUS
    if result["status"] in ("待补签", "待确认"):
        log("  （本轮记为可接受：下一轮 cron 会自动补签，不占运行失败名额）")
    return 0 if ok else 1


def print_trae_token() -> int:
    """打印本机 Trae accessToken，方便直接粘进 GitHub Secret。

    纯只读：只解密 storage.json 取值，不续期、不写文件、不碰 refreshToken。
    这是获取 Trae token 的唯一受支持方式——续期交给客户端自己，脚本不去抢。
    """
    acc = local_account()
    if not acc:
        log("[x] 未读到 Trae 登录态：请先在 Trae 客户端登录一次")
        return 1
    token = str(acc.get("accessToken") or "").strip()
    source = acc.get("_source") or "storage.json"

    if not token:
        log("[x] 本机只有 refreshToken，没有 accessToken（脚本不续期，换不出来）")
        log("    → 打开 Trae 客户端用一下，它会在 storage.json 里写入新的 accessToken")
        return 1

    exp = jwt_exp(token)
    if exp:
        left = exp - int(time.time())
        when = datetime.fromtimestamp(exp, BJ_TZ).strftime("%Y-%m-%d %H:%M")
        if left <= 0:
            log(f"[!] 这个 token 已于 {when}（北京时间）过期，复制过去也签不上")
            log("    → 打开 Trae 客户端用一下换取新的，再运行本命令")
        else:
            log(f"  · 到期时间 {when}（北京时间），还剩 {left // 86400} 天；来源 {source}")
            if left // 86400 < DEFAULT_WARN_DAYS:
                log("    → 天数偏少。客户端临近到期时才会自己换新，等它换过再取即可")
    else:
        log(f"  · token 无 exp 字段（来源 {source}）")

    print("----- 以下为 TRAE_ACCESS_TOKEN -----")
    print(token)
    print("----- 以上为 TRAE_ACCESS_TOKEN -----")
    return 0


def doctor() -> int:
    """离线自检：凭据文件、运行时、环境变量是否就绪（不解密、不联网、不打印 token）。

    参考 88lin/workbuddy-auto-signin 的 `doctor` 子命令：客户端升级改布局/改路径
    之后，先看这一步就能分清是「文件没更新」「运行时找错」还是「环境变量缺」。
    """
    log("=" * 56)
    log("  离线自检（--doctor）：不解密、不联网、不打印 token")
    log("=" * 56)
    if is_ci():
        log("[x] 云端没有本机凭据与客户端，自检请在本机运行")
        return 1
    problems = 0

    files = _auth_candidates()
    if not files:
        log("[x] 未找到 WorkBuddy 凭据文件（先登录 WorkBuddy 桌面端）")
        problems += 1
    for f in files:
        try:
            st = f.stat()
        except OSError as e:
            log(f"  · {f}  stat 失败：{e}")
            continue
        when = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            raw = (data.get("auth") or {}).get("accessToken")
            if isinstance(raw, dict):
                note = "加密信封"
            elif isinstance(raw, str) and raw.strip():
                note = "明文 token"
            else:
                note = "缺少 accessToken"
        except Exception as e:
            note = f"读取失败（{type(e).__name__}）"
        log(f"  · 凭据 {f}  {when}  {st.st_size}B  {note}")

    try:
        exe = find_runtime()
        log(f"  · 运行时 {exe}")
        reply = run_helper(exe, {"operation": "probe"})
        log(f"  · 运行时探针 OK（electron {reply.get('electron', '?')}）")
    except Exception as e:
        problems += 1
        log(f"  [x] 运行时不可用：{e}")

    # Trae 本机登录态检查（只读，不打印 token）
    storage_found = False
    for path in storage_paths():
        storage_found = True
        log(f"  · Trae 登录态 {path}")
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except Exception as e:
            problems += 1
            log(f"  [x] 读取失败：{type(e).__name__}")
            continue
        enc = data.get(STORAGE_KEY)
        did = device_id_in(data)
        log(f"  · Trae 设备号：{'已读取（' + mask_device_id(did) + '）' if did else '缺失'}")
        if not enc:
            problems += 1
            log(f"  [x] 缺少 {STORAGE_KEY}（先在 Trae 客户端登录）")
            continue
        try:
            auth = parse_auth(enc)
            token = str(auth.get("token") or "").strip()
            exp = jwt_exp(token)
            if not token:
                log("  [!] 信封里没有 accessToken（本脚本不续期，需等客户端写入新值）")
            elif exp:
                left = exp - int(time.time())
                when = datetime.fromtimestamp(exp, BJ_TZ).strftime("%Y-%m-%d %H:%M")
                state_note = f"已过期（{when}）" if left <= 0 else f"剩余 {left // 86400} 天（{when} 到期）"
                log(f"  · Trae token：{state_note}")
            else:
                log("  · Trae token：无 exp 字段")
        except Exception as e:
            problems += 1
            log(f"  [x] Trae 凭据解密失败：{e}")
    if not storage_found:
        if os.environ.get("TRAE_ACCESS_TOKEN", "").strip():
            log("  · Trae 未找到本机 storage.json（已有 TRAE_ACCESS_TOKEN 环境变量）")
        else:
            problems += 1
            log("  [x] 未找到 Trae storage.json（先登录 Trae 客户端，或设置 TRAE_ACCESS_TOKEN）")

    for name in ("WORKBUDDY_ACCESS_TOKEN", "WORKBUDDY_EXE", "WORKBUDDY_AUTH_FILE",
                 "TRAE_ACCESS_TOKEN", "TRAE_DEVICE_ID", "TRAE_UID", "TRAE_NAME",
                 "TRAE_USE_PROXY", "QODER_PAT", "QODER_REGION", "QODER_PAT_EXPIRES_AT",
                 "NOTIFY_WEBHOOK"):
        log(f"  · 环境变量 {name}：{'已设置' if os.environ.get(name, '').strip() else '未设置'}")
    log("  · Qoder：本地与云端均可用 QODER_PAT 运行；不读取客户端登录态，不写本地文件")

    log("-" * 56)
    log(f"  → {'全部就绪' if not problems else str(problems) + ' 项需处理'}")
    return 0 if not problems else 1


USAGE = """用法: python checkin.py [选项]

不带参数     WorkBuddy 签到 + 猫猫旅行，然后 Trae 签到；配置了 QODER_PAT 时
             再执行 Qoder 每日签到（本地环境变量或云端 Secret 均可，未配置则跳过）
--status     只读查询：WorkBuddy + 猫猫 + Trae；配置 Qoder 时也查 Qoder，
             不领取、不派出、不签到
--print-token
             从本机登录态解密 WorkBuddy token 并原样打印在分隔线之间
             （仅本机；不写任何本地文件；云端会拒绝）
--print-token trae
             打印本机 Trae 的 accessToken（纯只读，不续期、不写文件）
--no-depart  WorkBuddy 只签到，本次不派猫猫（等同环境变量 WORKBUDDY_NO_DEPART=1）
--force      Trae 忽略当日状态文件，强制重新查一次状态
--doctor     离线自检：凭据文件、运行时、Trae 登录态、环境变量；不联网、不打印 token
-h, --help   显示本帮助

注 1：--refresh 已移除，传入会直接报错并提示改用 --print-token。
注 2：Trae 的 token 续期已移除。refreshToken 是轮换链，脚本续期会让客户端那份
      作废、下次要重新登录，所以过期请打开客户端换新后重取 accessToken。
注 3：Qoder 本地用当前环境的 QODER_PAT，云端用 GitHub Secret；由脚本在内存中换
      短期任务令牌，不写本地文件、不提供 --print-token qoder。北京时间 10:00 前
      不发送请求（只记未开放）；未配置 PAT 时自动跳过。

环境变量：WORKBUDDY_ACCESS_TOKEN / WORKBUDDY_UID / WORKBUDDY_DOMAIN /
         WORKBUDDY_ENTERPRISE_ID / WORKBUDDY_ENDPOINT / WORKBUDDY_AUTH_FILE /
         WORKBUDDY_EXE / WORKBUDDY_NO_DEPART / TRAE_ACCESS_TOKEN / TRAE_UID /
         TRAE_NAME / TRAE_DEVICE_ID / TRAE_DEVICE_TYPE / TRAE_OS_VERSION /
         TRAE_STORAGE_PATH / TRAE_COOLDOWN_MIN / TRAE_USE_PROXY /
         TOKEN_WARN_DAYS / NOTIFY_WEBHOOK / NOTIFY_ALWAYS

Qoder（本地环境变量 / 云端 Secret 或 Variable）：
         QODER_PAT（pt- 开头的 PAT）/ QODER_REGION（默认 cn）/
         QODER_PAT_EXPIRES_AT（可选 YYYY-MM-DD）
"""


KNOWN_FLAGS = {"--status", "--print-token", "--no-depart", "--force",
               "--doctor", "--refresh", "-h", "--help"}


def _unknown_args(argv: list[str]) -> list[str]:
    """找出未识别的参数，避免拼错选项时静默落入默认签到流程。"""
    unknown = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if (arg == "--print-token" and i + 1 < len(argv)
                and argv[i + 1].lower() in ("trae", "trae-token")):
            i += 2
            continue
        if arg not in KNOWN_FLAGS:
            unknown.append(arg)
        i += 1
    return unknown


def main(argv=None) -> int:
    """一条命令跑完 WorkBuddy + Trae，配置了 QODER_PAT 时再跑 Qoder；任一模块异常不影响其他模块。"""
    argv = list(sys.argv[1:] if argv is None else argv)
    if "-h" in argv or "--help" in argv:
        print(USAGE, end="")
        return 0

    unknown = _unknown_args(argv)
    if unknown:
        log(f"[x] 未识别的参数：{' '.join(unknown)}（运行 python checkin.py -h 查看用法）")
        return 1

    if "--doctor" in argv:
        return doctor()

    if "--refresh" in argv:
        log("[x] --refresh 已移除：请改用 python checkin.py --print-token"
            "（仅本机，从登录态解密并打印，不写本地文件）")
        return 1

    if "--print-token" in argv:
        # 本机专用：内存解密 → 打印，方便直接粘进 GitHub Secret；不写任何本地文件
        if is_ci():
            log("[x] 云端环境不打印 token：请直接在 Settings 里更新 Secret，不要从日志里抄")
            return 1
        idx = argv.index("--print-token")
        nxt = argv[idx + 1].lower() if idx + 1 < len(argv) else ""
        if nxt in ("trae", "trae-token"):
            return print_trae_token()
        try:
            token = decrypt_local_token()
        except RuntimeError as e:
            log(f"[x] 获取本机 WorkBuddy token 失败：{e}")
            return 1
        exp = jwt_exp(token)
        if exp:
            left = exp - int(time.time())
            when = datetime.fromtimestamp(exp, BJ_TZ).strftime("%Y-%m-%d %H:%M")
            if left <= 0:
                log(f"[!] 这个 token 已于 {when}（北京时间）过期，复制过去会鉴权失败")
                log("    → 先在 WorkBuddy 客户端重新登录/刷新登录态，再运行本命令")
            else:
                log(f"  · 到期时间 {when}（北京时间），还剩 {left // 86400} 天")
        else:
            log("  · token 无 exp 字段")
        print("----- 以下为 token -----")
        print(token)
        print("----- 以上为 token -----")
        return 0

    status_only = "--status" in argv
    log("=" * 56)
    log(f"  WorkBuddy + Trae + Qoder 每日签到 --- {datetime.now(BJ_TZ).strftime('%Y-%m-%d %H:%M:%S')}")
    log(f"  模式：{'云端 (Secrets)' if is_ci() else '本地 (自动解密)'}"
        + ("   动作：只读查询" if status_only else ""))
    log("=" * 56)

    wb_ok = False
    try:
        wb_ok = run_workbuddy(argv) == 0
    except Exception as e:
        log(f"[!] WorkBuddy 模块异常：{type(e).__name__}: {e}")
        add_report("WorkBuddy 签到", "异常", f"{type(e).__name__}: {e}")

    tr_ok = False
    try:
        tr_ok = run_trae(argv) == 0
    except Exception as e:
        log(f"[!] Trae 模块异常：{type(e).__name__}: {e}")
        add_report("Trae 签到", "异常", f"{type(e).__name__}: {e}")

    qoder = None
    try:
        qoder_run = run_qoder(status_only=status_only)
        if qoder_run.get("state") != "skip":
            qoder = qoder_run
            log(f"  [{qoder['status']}] Qoder：{qoder['detail']}")
            add_report("Qoder 签到", qoder["status"], qoder.get("detail", ""))
    except Exception as e:
        # Qoder 异常不输出原始异常文本，避免任何意外凭据回显进入日志
        detail = f"Qoder 模块异常（{type(e).__name__}）"
        log(f"[!] {detail}")
        qoder = {"state": "fail", "status": "异常", "detail": detail}
        add_report("Qoder 签到", "异常", detail)

    qoder_failed = qoder is not None and qoder.get("state") == "fail"
    overall_ok = bool(wb_ok and tr_ok and not qoder_failed)
    log("-" * 56)
    log(_overall_headline(wb_ok, tr_ok, status_only=status_only, qoder=qoder))
    if overall_ok and qoder is not None and qoder.get("state") == "neutral":
        log("结果：查询完成（Qoder 未领取）" if status_only else "结果：部分完成（Qoder 未领取，不视为运行失败）")
    log("-" * 56)
    try:
        emit_summary(wb_ok, tr_ok, status_only=status_only, qoder=qoder)
    except Exception as e:
        log(f"[!] 汇总/通知输出异常（不影响签到结果）：{type(e).__name__}: {e}")
    return 0 if overall_ok else 1


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main())
