# -*- coding: utf-8 -*-
"""checkin.py 的离线单元测试（不联网、不读写真实凭据/配置）。"""
import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import checkin  # noqa: E402


def make_jwt(payload: dict) -> str:
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return "eyJhbGciOiJIUzI1NiJ9." + body + ".sig"


class CryptoTests(unittest.TestCase):
    def test_aes128_cbc_nist_vector(self):
        # NIST SP 800-38A F.2.1 CBC-AES128.Decrypt 第一块
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        ct = bytes.fromhex("7649abac8119b246cee98e9b12e9197d")
        pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        self.assertEqual(checkin.aes128_cbc_decrypt(key, iv, ct), pt)

    def test_decrypt_storage_value_rejects_bad_header(self):
        with self.assertRaises(ValueError):
            checkin.decrypt_storage_value(base64.b64encode(b"\x00" * 64).decode())


class JwtAndStateTests(unittest.TestCase):
    def test_jwt_exp_seconds_and_millis(self):
        exp = int(time.time()) + 3600
        self.assertEqual(checkin.jwt_exp(make_jwt({"exp": exp})), exp)
        self.assertEqual(checkin.jwt_exp(make_jwt({"exp": exp * 1000})), exp)
        self.assertEqual(checkin.jwt_exp("not-a-jwt"), 0)

    def test_jwt_uid(self):
        self.assertEqual(checkin.jwt_uid(make_jwt({"data": {"id": "u-1"}})), "u-1")

    def test_mask_device_id(self):
        self.assertEqual(checkin.mask_device_id("1234567890123456"), "1234***3456")
        self.assertEqual(checkin.mask_device_id(""), "-")
        self.assertEqual(checkin.mask_device_id("1234"), "***")

    def test_load_state_resets_across_days(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "state.json"
            path.write_text(json.dumps({"date": "2000-01-01", "done": {"u": {}},
                                        "cooldown": {"u": "2000-01-01 00:00"}}), encoding="utf-8")
            with mock.patch.object(checkin, "STATE_FILE", path):
                state = checkin.load_state()
            self.assertEqual(state["date"], checkin.today())
            self.assertEqual(state["done"], {})
            self.assertEqual(state["cooldown"], {})

    def test_cooldown_roundtrip_beijing_time(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "state.json"
            state = {"date": checkin.today(), "done": {}, "cooldown": {}}
            with mock.patch.object(checkin, "STATE_FILE", path):
                checkin.set_cooldown("u1", state, 30)
            left = checkin.cooldown_left("u1", state)
            self.assertTrue(1700 <= left <= 1800, left)
            expected = checkin.datetime.fromtimestamp(time.time() + 1800, checkin.BJ_TZ)
            self.assertEqual(state["cooldown"]["u1"][:13], expected.strftime("%Y-%m-%d %H"))


class CredentialTests(unittest.TestCase):
    def test_credential_problem(self):
        self.assertIsNone(checkin.credential_problem({"accessToken": "eyJabc.def.ghi"}))
        self.assertIn("refreshToken", checkin.credential_problem({"accessToken": "", "refreshToken": "r"}))
        self.assertIn("不是 JWT", checkin.credential_problem({"accessToken": "plain"}))
        self.assertIn("填成了 refreshToken", checkin.credential_problem({"accessToken": "abc=.123456"}))

    def test_pick_account_ci_only_uses_env(self):
        local = {"accessToken": "eyJx.y.z", "_source": "storage.json", "deviceId": "1" * 16}
        with mock.patch.object(checkin, "is_ci", return_value=True), \
             mock.patch.object(checkin, "env_account", return_value=None):
            self.assertEqual(checkin.pick_account(local), (None, ""))

        env = {"accessToken": "eyJenv.x.y", "_local": False}
        with mock.patch.object(checkin, "is_ci", return_value=True), \
             mock.patch.object(checkin, "env_account", return_value=env):
            acc, source = checkin.pick_account(local)
            self.assertIs(acc, env)
            self.assertIn("环境变量", source)

    def test_pick_account_local_no_config_fallback(self):
        with mock.patch.object(checkin, "is_ci", return_value=False), \
             mock.patch.object(checkin, "env_account", return_value=None):
            self.assertEqual(checkin.pick_account(None), (None, ""))

    def test_local_workbuddy_creds_merges_metadata_without_writing(self):
        meta = {"account_name": "nick", "uid": "u1",
                "domain": "www.workbuddy.cn", "enterprise_id": "e1"}
        with mock.patch.object(checkin, "is_ci", return_value=False), \
             mock.patch.object(checkin, "_decrypt_local_with_file",
                               return_value=("tok", Path("auth.info"))), \
             mock.patch.object(checkin, "_local_auth_meta", return_value=meta), \
             mock.patch.object(Path, "write_text", side_effect=AssertionError("不应写文件")):
            creds = checkin.local_workbuddy_creds()
        self.assertEqual(creds["access_token"], "tok")
        self.assertEqual(creds["account_name"], "nick")
        self.assertEqual(creds["uid"], "u1")
        self.assertEqual(creds["enterprise_id"], "e1")

    def test_local_workbuddy_creds_refused_in_ci(self):
        with mock.patch.object(checkin, "is_ci", return_value=True), \
             mock.patch.object(checkin, "_decrypt_local_with_file") as dec:
            self.assertIsNone(checkin.local_workbuddy_creds())
            dec.assert_not_called()

    def test_load_credentials_env_takes_priority_over_local(self):
        env_creds = {"access_token": "envtok", "account_name": "env"}
        with mock.patch.object(checkin, "is_ci", return_value=False), \
             mock.patch.object(checkin, "_creds_from_env", return_value=env_creds), \
             mock.patch.object(checkin, "local_workbuddy_creds") as local:
            self.assertIs(checkin.load_credentials(), env_creds)
            local.assert_not_called()
        with mock.patch.object(checkin, "is_ci", return_value=False), \
             mock.patch.object(checkin, "_creds_from_env", return_value=None), \
             mock.patch.object(checkin, "local_workbuddy_creds", return_value=env_creds) as local:
            self.assertIs(checkin.load_credentials(), env_creds)
            local.assert_called_once()

    def test_helper_env_excludes_secrets(self):
        with mock.patch.dict(os.environ, {"TRAE_ACCESS_TOKEN": "secret",
                                          "WORKBUDDY_ACCESS_TOKEN": "secret2",
                                          "PATH": os.environ.get("PATH", "")}, clear=False):
            env = checkin._helper_env()
        self.assertNotIn("TRAE_ACCESS_TOKEN", env)
        self.assertNotIn("WORKBUDDY_ACCESS_TOKEN", env)
        self.assertEqual(env["ELECTRON_RUN_AS_NODE"], "1")


class RunCheckinTests(unittest.TestCase):
    def test_claim_code_zero_without_credit_requeries(self):
        responses = [
            (200, {"data": {"today_checked_in": False}}),
            (200, {"code": 0}),
            (200, {"data": {"today_checked_in": True, "today_credit": 10}}),
        ]
        with mock.patch.object(checkin, "request", side_effect=responses):
            ok, info = checkin.run_checkin({"Authorization": "Bearer x"})
        self.assertTrue(ok)
        self.assertEqual(info["result"], "CLAIMED")
        self.assertIn("回查已到账", info["report"])

    def test_claim_network_error(self):
        responses = [(200, {"data": {"today_checked_in": False}}), (-1, {"error": "timeout"})]
        with mock.patch.object(checkin, "request", side_effect=responses):
            ok, info = checkin.run_checkin({"Authorization": "Bearer x"})
        self.assertFalse(ok)
        self.assertEqual(info["result"], "NETWORK")


class RunOneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state_path = Path(self.tmp.name) / "state.json"
        self.patchers = [
            mock.patch.object(checkin, "STATE_FILE", self.state_path),
        ]
        for p in self.patchers:
            p.start()
            self.addCleanup(p.stop)
        self.acc = {"accessToken": "eyJx.y.z", "name": "tester", "uid": "u1",
                    "deviceId": "1234567890123456"}
        self.state = {"date": checkin.today(), "done": {}, "cooldown": {}}

    def run_case(self, status_side_effect, claim_result):
        with mock.patch.object(checkin, "device_id_for", return_value="1234567890123456"), \
             mock.patch.object(checkin, "token_usable", return_value=True), \
             mock.patch.object(checkin, "status_of", side_effect=status_side_effect), \
             mock.patch.object(checkin, "claim_once", return_value=claim_result):
            return checkin.run_one(dict(self.acc), None, self.state)

    def test_missing_device(self):
        with mock.patch.object(checkin, "device_id_for", return_value=""):
            res = checkin.run_one(dict(self.acc), None, self.state)
        self.assertEqual(res["status"], "缺少设备号")

    def test_already_checked_in(self):
        res = self.run_case([{"ok": True, "code": 0, "http": 200, "credits": 100}],
                            (200, 9004, "already", None))
        self.assertEqual(res["status"], "已签到")
        self.assertIn("u1", self.state["done"])

    def test_rate_limit_sets_cooldown(self):
        res = self.run_case([{"ok": False, "code": 0, "http": 200, "credits": None, "enable": True}],
                            (200, 9074, "busy", None))
        self.assertEqual(res["status"], "待补签")
        self.assertIn("u1", self.state["cooldown"])

    def test_claim_network_error_is_deferred(self):
        res = self.run_case([{"ok": False, "code": 0, "http": 200, "credits": None, "enable": True}],
                            (-1, -1, "timeout", None))
        self.assertEqual(res["status"], "待补签")
        self.assertIn("u1", self.state["cooldown"])

    def test_claim_success(self):
        res = self.run_case([
            {"ok": False, "code": 0, "http": 200, "credits": None, "enable": True},
            {"ok": True, "code": 0, "http": 200, "credits": 100, "enable": True},
        ], (200, 0, "ok", 100))
        self.assertEqual(res["status"], "签到成功")
        self.assertIn("u1", self.state["done"])

    def test_not_enabled(self):
        res = self.run_case([{"ok": False, "code": 0, "http": 200, "credits": None, "enable": False}],
                            (200, 0, "ok", None))
        self.assertEqual(res["status"], "未开放")
        self.assertIn("u1", self.state["done"])


class SummaryAndCliTests(unittest.TestCase):
    def tearDown(self):
        checkin.REPORT_ROWS.clear()

    def test_emit_summary_writes_step_summary(self):
        with tempfile.TemporaryDirectory() as td:
            summary = Path(td) / "summary.md"
            checkin.add_report("Trae 签到", "待补签", "9074 | 限流\n冷却")
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary),
                                              "NOTIFY_WEBHOOK": ""}, clear=False):
                checkin.emit_summary(False, False)
            text = summary.read_text(encoding="utf-8")
        self.assertIn("| Trae 签到 | 待补签 | 9074 \\| 限流 冷却 |", text)
        self.assertIn("失败", text)

    def test_emit_summary_partial_success_headline(self):
        with tempfile.TemporaryDirectory() as td:
            summary = Path(td) / "summary.md"
            checkin.add_report("WorkBuddy 签到", "成功", "已签")
            checkin.add_report("Trae 签到", "失败", "x")
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary),
                                              "NOTIFY_WEBHOOK": ""}, clear=False):
                checkin.emit_summary(True, False)
            text = summary.read_text(encoding="utf-8")
        self.assertIn("- 结果：失败", text)
        self.assertIn("WorkBuddy 成功 ｜ Trae 运行失败", text)

    def test_emit_summary_webhook_failure_is_swallowed(self):
        checkin.add_report("Trae 签到", "失败", "x")
        with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": "", "NOTIFY_WEBHOOK": "http://127.0.0.1:1/x"},
                             clear=False), \
             mock.patch.object(checkin.urllib.request, "urlopen", side_effect=OSError("down")):
            checkin.emit_summary(False, False)  # 不应抛异常

    def test_unknown_option_is_rejected(self):
        with mock.patch.object(checkin, "run_workbuddy") as wb, \
             mock.patch.object(checkin, "run_trae") as tr:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = checkin.main(["--stauts"])
            wb.assert_not_called()
            tr.assert_not_called()
        self.assertEqual(rc, 1)
        self.assertIn("未识别的参数", buf.getvalue())

    def test_print_token_shows_expiry(self):
        token = make_jwt({"exp": int(time.time()) + 3 * 86400})
        with mock.patch.object(checkin, "is_ci", return_value=False), \
             mock.patch.object(checkin, "decrypt_local_token", return_value=token):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = checkin.main(["--print-token"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("到期时间", out)
        self.assertIn("还剩", out)
        self.assertIn(token, out)

    def test_refresh_command_is_rejected(self):
        with mock.patch.object(checkin, "is_ci", return_value=False), \
             mock.patch.object(checkin, "decrypt_local_token") as dec:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = checkin.main(["--refresh"])
            dec.assert_not_called()
        self.assertEqual(rc, 1)
        out = buf.getvalue()
        self.assertIn("已移除", out)
        self.assertIn("--print-token", out)

    def test_print_token_prints_without_writing_files(self):
        with mock.patch.object(checkin, "is_ci", return_value=False), \
             mock.patch.object(checkin, "decrypt_local_token", return_value="abc.def.ghi"), \
             mock.patch.object(checkin, "_save_json") as save, \
             mock.patch.object(Path, "write_text", side_effect=AssertionError("不应写文件")):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = checkin.main(["--print-token"])
            save.assert_not_called()
        self.assertEqual(rc, 0)
        self.assertIn("abc.def.ghi", buf.getvalue())

    def test_print_token_refused_in_ci(self):
        with mock.patch.object(checkin, "is_ci", return_value=True), \
             mock.patch.object(checkin, "decrypt_local_token") as dec:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = checkin.main(["--print-token"])
            dec.assert_not_called()
        self.assertEqual(rc, 1)
        self.assertNotIn("abc.def", buf.getvalue())


QODER_TEST_PAT = "pt-test-secret-1234567890"
QODER_TEST_JT = "jt-test-job-token-9876543210"


def qoder_campaign(cid="camp-1", status="CLAIMABLE", **overrides):
    now = int(time.time() * 1000)
    row = {
        "campaignId": cid, "actionType": "CLAIM_BENEFIT", "claimStatus": status,
        "startAt": now - 3600000, "endAt": now + 3600000,
        "title": "每日签到奖励",
        "benefit": {"kind": "CREDITS", "amount": 100, "validity": {"days": 30},
                    "modelScope": {"modelSeries": {"key": "ALL_MODELS"}}},
    }
    row.update(overrides)
    return row


def qoder_env(**overrides):
    env = {"QODER_PAT": QODER_TEST_PAT, "QODER_REGION": "cn"}
    env.update(overrides)
    return env


def qoder_exchange_ok():
    return 200, {"accessToken": QODER_TEST_JT, "refreshToken": "jrt-never-used"}


class QoderHelperTests(unittest.TestCase):
    def test_campaign_time_seconds_millis_and_iso(self):
        self.assertEqual(checkin._qoder_time_ms(1700000000), 1700000000000)
        self.assertEqual(checkin._qoder_time_ms(1700000000000), 1700000000000)
        self.assertEqual(checkin._qoder_time_ms("2026-12-23T02:00:00Z"),
                         int(checkin.datetime(2026, 12, 23, 10, 0, tzinfo=checkin.BJ_TZ).timestamp() * 1000))
        for bad in ("bad", True, float("inf"), float("nan"), "inf", "nan", -1):
            self.assertIsNone(checkin._qoder_time_ms(bad), bad)

    def test_amount_formatting_requires_positive_finite(self):
        self.assertEqual(checkin._qoder_fmt_amount(100), "100")
        self.assertEqual(checkin._qoder_fmt_amount(12.5), "12.50")
        for bad in (0, -1, "inf", "nan", None, True):
            self.assertEqual(checkin._qoder_fmt_amount(bad), "", bad)

    def test_validate_campaign_rows_requires_unique_ids(self):
        self.assertEqual(checkin._qoder_validate_rows([qoder_campaign(cid="a"), qoder_campaign(cid="b")]), "")
        self.assertIn("缺少 campaignId", checkin._qoder_validate_rows([{"title": "no id"}]))
        self.assertIn("重复 campaignId", checkin._qoder_validate_rows(
            [qoder_campaign(cid="dup"), qoder_campaign(cid="dup")]))

    def test_quota_total_parses_known_pools_and_fails_soft(self):
        payload = {"data": {
            "userQuota": {"remaining": "100"}, "addOnQuota": {"remaining": 50},
            "dedicatedResourcePackages": [{"remaining": 25}],
            "orgResourcePackage": {"remaining": 10},
        }}
        with mock.patch.object(checkin, "_qoder_http", return_value=(200, payload)):
            self.assertEqual(checkin._qoder_quota_total(checkin.QODER_BASES["cn"], "jt"), 185.0)
        with mock.patch.object(checkin, "_qoder_http", return_value=(200, {"data": {"other": 1}})):
            self.assertIsNone(checkin._qoder_quota_total(checkin.QODER_BASES["cn"], "jt"))
        with mock.patch.object(checkin, "_qoder_http", return_value=(403, {"code": "112"})):
            self.assertIsNone(checkin._qoder_quota_total(checkin.QODER_BASES["cn"], "jt"))
        with mock.patch.object(checkin, "_qoder_http", side_effect=OSError("down")):
            self.assertIsNone(checkin._qoder_quota_total(checkin.QODER_BASES["cn"], "jt"))

    def test_daily_campaign_recognized_by_title(self):
        self.assertTrue(checkin._qoder_campaign_is_daily(qoder_campaign()))
        self.assertTrue(checkin._qoder_campaign_is_daily(qoder_campaign(title="Daily reward")))
        self.assertFalse(checkin._qoder_campaign_is_daily(qoder_campaign(title="Pro 升级福利")))

    def test_daily_campaign_structural_fallback(self):
        row = qoder_campaign(title="限时回馈")
        self.assertTrue(checkin._qoder_campaign_is_daily(row))
        row = qoder_campaign(title="限时回馈")
        row["benefit"]["validity"]["days"] = 90
        self.assertFalse(checkin._qoder_campaign_is_daily(row))
        row = qoder_campaign(title="限时回馈")
        row["benefit"]["amount"] = 1800
        self.assertFalse(checkin._qoder_campaign_is_daily(row))

    def test_daily_campaign_rejects_limited_scope_and_other_types(self):
        limited = {"kind": "CREDITS", "amount": 100, "validity": {"days": 30},
                   "modelScope": {"modelSeries": {"key": "sonus"}}}
        self.assertFalse(checkin._qoder_campaign_is_daily(
            qoder_campaign(title="每日签到奖励", benefit=limited)))
        self.assertFalse(checkin._qoder_campaign_is_daily(
            qoder_campaign(actionType="REDEEM_CODE")))
        self.assertFalse(checkin._qoder_campaign_is_daily(
            qoder_campaign(actionType="")))
        benefit = {"kind": "COUPON", "amount": 100, "validity": {"days": 30}}
        self.assertFalse(checkin._qoder_campaign_is_daily(
            qoder_campaign(benefit=benefit)))
        self.assertFalse(checkin._qoder_campaign_is_daily(
            qoder_campaign(title="每日 Sonus 奖励")))

    def test_job_token_from_response_shapes_never_returns_pat(self):
        self.assertEqual(checkin._qoder_token_from({"accessToken": "jt-a"}), "jt-a")
        self.assertEqual(checkin._qoder_token_from({"data": {"token": "jt-b"}}), "jt-b")
        self.assertEqual(checkin._qoder_token_from({"jobToken": "jt-c"}), "jt-c")
        self.assertEqual(checkin._qoder_token_from({"accessToken": QODER_TEST_PAT}), "")

    def test_exchange_pat_field_fallback(self):
        responses = [(400, {"msg": "bad field"}), (200, {"data": {"token": "jt-fallback"}})]
        with mock.patch.object(checkin, "_qoder_http", side_effect=responses) as http:
            token = checkin._qoder_exchange_pat(QODER_TEST_PAT, checkin.QODER_BASES["cn"])
        self.assertEqual(token, "jt-fallback")
        self.assertEqual(http.call_args_list[0].kwargs["payload"], {"personal_token": QODER_TEST_PAT})
        self.assertEqual(http.call_args_list[1].kwargs["payload"],
                         {"personal_access_token": QODER_TEST_PAT})

    def test_claim_verdicts(self):
        already = checkin._qoder_claim_verdict(200, {"data": {"status": "CLAIMED", "replayed": True}})
        self.assertEqual(already["kind"], "already")
        blocked = checkin._qoder_claim_verdict(200, {"data": {"status": "BLOCKED",
                                                             "failureCode": "SAME_PERSON_ALREADY_CLAIMED"}})
        self.assertEqual(blocked["kind"], "blocked")
        stock = checkin._qoder_claim_verdict(200, {"data": {"failureCode": "REDEMPTION_CODE_OUT_OF_STOCK"}})
        self.assertEqual(stock["kind"], "out_of_stock")
        inactive = checkin._qoder_claim_verdict(200, {"data": {"failureCode": "CAMPAIGN_NOT_ACTIVE"}})
        self.assertEqual(inactive["kind"], "not_active")
        ineligible = checkin._qoder_claim_verdict(200, {"data": {"failureCode": "ACHIEVEMENT_NOT_COMPLETED"}})
        self.assertEqual(ineligible["kind"], "ineligible")
        risk = checkin._qoder_claim_verdict(200, {"data": {"failureCode": "RISK_BLOCKED"}})
        self.assertEqual(risk["kind"], "risk")
        success = checkin._qoder_claim_verdict(
            200, {"data": {"status": "CLAIMED", "benefit": {"amount": 100}}})
        self.assertEqual((success["kind"], success["amount"]), ("success", 100.0))
        unknown = checkin._qoder_claim_verdict(200, {"data": {"status": "WHATEVER"}})
        self.assertEqual(unknown["kind"], "error")
        conflict = checkin._qoder_claim_verdict(409, {"data": {"failureCode": "REPLAYED"}})
        self.assertEqual(conflict["kind"], "already")

    def test_safe_text_redacts_pat_bearer_and_prefixed_tokens(self):
        text = checkin._qoder_safe_text(
            f"bad {QODER_TEST_PAT} Bearer {QODER_TEST_JT} jrt-abc dt-xyz",
            (QODER_TEST_PAT, QODER_TEST_JT))
        for secret in (QODER_TEST_PAT, QODER_TEST_JT, "jrt-abc", "dt-xyz", "Bearer jt"):
            self.assertNotIn(secret, text)
        self.assertIn("***", text)

    def test_http_refuses_non_official_host_without_network(self):
        for url in ("https://evil.example/x", "http://openapi.qoder.com.cn/x",
                    "https://user@openapi.qoder.com.cn/x"):
            with mock.patch.object(checkin, "_qoder_opener") as opener:
                with self.assertRaises(checkin.QoderFailure):
                    checkin._qoder_http("GET", url)
                opener.assert_not_called()

    def test_redirect_handler_refuses_all_redirects(self):
        self.assertIsNone(checkin._QoderNoRedirect().redirect_request(
            None, None, 302, "Found", {}, "https://openapi.qoder.com.cn/other"))

    def test_campaign_rows_parser(self):
        self.assertEqual(checkin._qoder_campaign_rows({"campaigns": []}), [])
        self.assertEqual(checkin._qoder_campaign_rows({"data": {"campaigns": [{"id": "1"}]}}),
                         [{"id": "1"}])
        self.assertEqual(checkin._qoder_campaign_rows({"showCampaign": False}), [])
        self.assertIsNone(checkin._qoder_campaign_rows({"unexpected": True}))
        self.assertIsNone(checkin._qoder_campaign_rows(None))

    def test_campaign_active_window(self):
        now = int(time.time() * 1000)
        self.assertTrue(checkin._qoder_campaign_active(
            qoder_campaign(startAt=now - 1000, endAt=now + 60000), now))
        self.assertFalse(checkin._qoder_campaign_active(
            qoder_campaign(startAt=now + 60000, endAt=now + 120000), now))
        self.assertFalse(checkin._qoder_campaign_active(
            qoder_campaign(startAt=now - 120000, endAt=now - 60000), now))


class QoderRunTests(unittest.TestCase):
    def tearDown(self):
        checkin.REPORT_ROWS.clear()

    def run_case(self, responses, status_only=False, env=None, before_reset=False, quota=None):
        http = mock.Mock(side_effect=responses)
        quota_mock = mock.Mock(side_effect=list(quota) if quota else None, return_value=None)
        with mock.patch.dict(os.environ, env if env is not None else qoder_env(), clear=True), \
             mock.patch.object(checkin, "_qoder_http", http), \
             mock.patch.object(checkin, "_qoder_before_reset", return_value=before_reset), \
             mock.patch.object(checkin, "_qoder_quota_total", quota_mock), \
             mock.patch.object(checkin.time, "sleep"), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            result = checkin.run_qoder(status_only=status_only)
        return result, out.getvalue(), http

    def test_local_with_pat_runs_without_github_actions(self):
        claimed = qoder_campaign(status="CLAIMED")
        result, out, http = self.run_case([
            qoder_exchange_ok(), (200, {"campaigns": [claimed]}),
            (200, {"data": {"status": "CLAIMED", "replayed": True}}),
        ], env=qoder_env())
        self.assertEqual((result["state"], result["status"]), ("pass", "今日已领"))
        self.assertEqual(http.call_count, 3)
        self.assertIn("本地环境变量", out)
        combined = out + json.dumps(result)
        for secret in (QODER_TEST_PAT, QODER_TEST_JT, "jrt-never-used"):
            self.assertNotIn(secret, combined)

    def test_local_with_plain_ci_flag_also_runs(self):
        claimed = qoder_campaign(status="CLAIMED")
        result, out, http = self.run_case([
            qoder_exchange_ok(), (200, {"campaigns": [claimed]}),
            (200, {"data": {"status": "CLAIMED", "replayed": True}}),
        ], env=qoder_env(CI="true"))
        self.assertEqual((result["state"], result["status"]), ("pass", "今日已领"))
        self.assertEqual(http.call_count, 3)

    def test_missing_pat_skips_without_network_in_local_and_actions(self):
        for empty_env in ({}, {"CI": "true"}, {"GITHUB_ACTIONS": "true"}):
            result, out, http = self.run_case([], env=empty_env)
            self.assertEqual(result["state"], "skip")
            http.assert_not_called()
            self.assertIn("未配置 QODER_PAT", out)
            self.assertNotIn(QODER_TEST_PAT, out)

    def test_unsupported_region_fails_before_network(self):
        result, out, http = self.run_case([], env=qoder_env(QODER_REGION="global"))
        self.assertEqual(result["state"], "fail")
        self.assertIn("仅支持 cn", result["detail"])
        http.assert_not_called()
        self.assertNotIn(QODER_TEST_PAT, out + json.dumps(result))

    def test_non_pat_prefix_fails_before_network(self):
        non_pat = "dt-not-a-pat-1234567890"
        result, out, http = self.run_case([], env=qoder_env(QODER_PAT=non_pat))
        self.assertEqual(result["state"], "fail")
        self.assertEqual(result["status"], "鉴权失败")
        http.assert_not_called()
        self.assertNotIn(non_pat, out + json.dumps(result))

    def test_exchange_auth_failure_is_sanitized(self):
        result, out, http = self.run_case(
            [(401, {"msg": f"invalid {QODER_TEST_PAT}"})], env=qoder_env())
        self.assertEqual((result["state"], result["status"]), ("fail", "鉴权失败"))
        self.assertEqual(http.call_count, 1)
        self.assertNotIn(QODER_TEST_PAT, out + json.dumps(result))

    def test_before_10am_makes_zero_qoder_requests(self):
        result, out, http = self.run_case([], before_reset=True)
        self.assertEqual((result["state"], result["status"]), ("neutral", "未开放"))
        self.assertIn("10:00", result["detail"])
        http.assert_not_called()
        self.assertNotIn(QODER_TEST_PAT, out + json.dumps(result))

    def test_claimed_row_rechecked_with_idempotent_claim_replayed(self):
        campaign = qoder_campaign(status="CLAIMED")
        result, out, http = self.run_case([
            qoder_exchange_ok(),
            (200, {"data": {"campaigns": [campaign]}}),
            (200, {"data": {"status": "CLAIMED", "replayed": True}}),
        ])
        self.assertEqual((result["state"], result["status"]), ("pass", "今日已领"))
        self.assertEqual(http.call_count, 3)
        self.assertIn("/claim", http.call_args_list[2].args[1])

    def test_claimed_recheck_new_claim_confirmed_by_quota(self):
        result, out, http = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [qoder_campaign(status="CLAIMED")]}),
            (200, {"data": {"status": "CLAIMED", "benefit": {"amount": 100}}}),
        ], quota=[900, 1000])
        self.assertEqual((result["state"], result["status"]), ("pass", "签到成功"))
        self.assertIn("+100 Credits", result["detail"])
        self.assertIn("额度回读已确认 +100", result["detail"])
        self.assertEqual(http.call_count, 3)

    def test_claimed_recheck_quota_not_increased_is_pending(self):
        result, out, http = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [qoder_campaign(status="CLAIMED")]}),
            (200, {"data": {"status": "CLAIMED", "benefit": {"amount": 100}}}),
        ], quota=[1000, 900])
        self.assertEqual((result["state"], result["status"]), ("neutral", "待确认"))
        self.assertIn("额度回读未增加", result["detail"])
        self.assertEqual(http.call_count, 3)

    def test_claimed_recheck_quota_unavailable_is_pending(self):
        result, out, http = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [qoder_campaign(status="CLAIMED")]}),
            (200, {"data": {"status": "CLAIMED", "benefit": {"amount": 100}}}),
        ])
        self.assertEqual((result["state"], result["status"]), ("neutral", "待确认"))
        self.assertIn("额度回读不可用", result["detail"])
        self.assertEqual(http.call_count, 3)

    def test_claimed_status_only_does_not_claim(self):
        result, out, http = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [qoder_campaign(status="CLAIMED")]}),
        ], status_only=True)
        self.assertEqual((result["state"], result["status"]), ("neutral", "待确认"))
        self.assertEqual(http.call_count, 2)
        self.assertFalse(any("/claim" in call.args[1] for call in http.call_args_list))

    def test_claimable_preferred_over_old_claimed_row(self):
        old_claimed = qoder_campaign(cid="old", status="CLAIMED")
        new_claimable = qoder_campaign(cid="new", status="CLAIMABLE")
        result, out, http = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [old_claimed, new_claimable]}),
            (200, {"data": {"status": "CLAIMED", "benefit": {"amount": 100}}}),
            (200, {"campaigns": [qoder_campaign(cid="old", status="CLAIMED"),
                                 qoder_campaign(cid="new", status="CLAIMED")]}),
        ])
        self.assertEqual((result["state"], result["status"]), ("pass", "签到成功"))
        self.assertEqual(http.call_count, 4)
        self.assertIn("/new/claim", http.call_args_list[2].args[1])
        self.assertNotIn("/old/claim", http.call_args_list[2].args[1])

    def test_duplicate_campaign_ids_reject_whole_list(self):
        rows = [qoder_campaign(cid="dup"), qoder_campaign(cid="dup")]
        result, out, http = self.run_case([qoder_exchange_ok(), (200, {"campaigns": rows})])
        self.assertEqual(result["state"], "fail")
        self.assertIn("重复 campaignId", result["detail"])
        self.assertEqual(http.call_count, 2)

    def test_missing_campaign_id_rejects_whole_list(self):
        rows = [{"id": "", "title": "缺 ID"}]
        result, out, http = self.run_case([qoder_exchange_ok(), (200, {"campaigns": rows})])
        self.assertEqual(result["state"], "fail")
        self.assertIn("缺少 campaignId", result["detail"])
        self.assertEqual(http.call_count, 2)

    def test_claim_success_requires_same_campaign_verification(self):
        pending = qoder_campaign(cid="camp/1", status="CLAIMABLE")
        claimed = qoder_campaign(cid="camp/1", status="CLAIMED")
        result, out, http = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [pending]}),
            (200, {"data": {"status": "CLAIMED", "benefit": {"amount": 100}}}),
            (200, {"campaigns": [claimed]}),
        ])
        self.assertEqual((result["state"], result["status"]), ("pass", "签到成功"))
        self.assertIn("+100 Credits", result["detail"])
        calls = http.call_args_list
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[0].args[0], "POST")
        self.assertEqual(calls[0].kwargs["payload"], {"personal_token": QODER_TEST_PAT})
        self.assertEqual(calls[2].args[0], "POST")
        self.assertIn("/sash/api/v1/me/campaigns/camp%2F1/claim", calls[2].args[1])
        self.assertIsNone(calls[2].kwargs["payload"])
        self.assertEqual(calls[2].kwargs["headers"]["Cosy-ClientType"], "10")
        combined = out + json.dumps(result)
        for secret in (QODER_TEST_PAT, QODER_TEST_JT, "jrt-never-used"):
            self.assertNotIn(secret, combined)

    def test_claim_success_unconfirmed_is_neutral(self):
        pending = qoder_campaign()
        result, out, _ = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [pending]}),
            (200, {"data": {"status": "CLAIMED", "benefit": {"amount": 100}}}),
            (200, {"campaigns": [qoder_campaign(status="CLAIMABLE")]}),
        ])
        self.assertEqual((result["state"], result["status"]), ("neutral", "待确认"))
        self.assertNotIn("签到成功", out)

    def test_old_claimed_campaign_does_not_confirm_new_claim(self):
        result, out, _ = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [qoder_campaign(cid="today")]}),
            (200, {"data": {"status": "CLAIMED", "benefit": {"amount": 100}}}),
            (200, {"campaigns": [qoder_campaign(cid="yesterday", status="CLAIMED")]}),
        ])
        self.assertEqual((result["state"], result["status"]), ("neutral", "待确认"))

    def test_replayed_claim_is_already(self):
        result, out, http = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [qoder_campaign()]}),
            (200, {"data": {"status": "CLAIMED", "replayed": True}}),
        ])
        self.assertEqual((result["state"], result["status"]), ("pass", "今日已领"))
        self.assertEqual(http.call_count, 3)

    def test_blocked_is_neutral_and_not_retried(self):
        result, out, http = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [qoder_campaign()]}),
            (200, {"data": {"status": "BLOCKED", "failureCode": "SAME_PERSON_ALREADY_CLAIMED"}}),
        ])
        self.assertEqual((result["state"], result["status"]), ("neutral", "同人已领"))
        self.assertEqual(http.call_count, 3)

    def test_auth_expired_reexchanges_once_then_succeeds(self):
        result, out, http = self.run_case([
            qoder_exchange_ok(),
            (401, {"msg": "token expired"}),
            (200, {"accessToken": "jt-second-job-token"}),
            (200, {"campaigns": [qoder_campaign()]}),
            (200, {"data": {"status": "CLAIMED", "replayed": True}}),
        ])
        self.assertEqual((result["state"], result["status"]), ("pass", "今日已领"))
        exchange_calls = [call for call in http.call_args_list if "/jobToken/exchange" in call.args[1]]
        self.assertEqual(len(exchange_calls), 2)
        combined = out + json.dumps(result)
        for secret in (QODER_TEST_PAT, QODER_TEST_JT, "jt-second-job-token"):
            self.assertNotIn(secret, combined)

    def test_claim_network_error_verified_by_recheck(self):
        result, out, _ = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [qoder_campaign()]}),
            (-1, {"error": "TimeoutError"}),
            (200, {"campaigns": [qoder_campaign(status="CLAIMED")]}),
        ])
        self.assertEqual((result["state"], result["status"]), ("pass", "签到成功"))
        self.assertIn("回查已确认", result["detail"])

    def test_claim_network_error_unconfirmed_is_neutral(self):
        result, out, http = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [qoder_campaign()]}),
            (-1, {"error": "TimeoutError"}),
            (200, {"campaigns": [qoder_campaign()]}),
        ])
        self.assertEqual((result["state"], result["status"]), ("neutral", "待确认"))
        self.assertEqual(http.call_count, 4)

    def test_status_only_never_claims(self):
        result, out, http = self.run_case(
            [qoder_exchange_ok(), (200, {"campaigns": [qoder_campaign()]})], status_only=True)
        self.assertEqual((result["state"], result["status"]), ("neutral", "今日可领"))
        self.assertEqual(http.call_count, 2)
        self.assertFalse(any("/claim" in call.args[1] for call in http.call_args_list))

    def test_non_daily_campaign_is_not_claimed(self):
        pro = qoder_campaign(title="Pro 升级福利",
                             benefit={"kind": "CREDITS", "amount": 1800})
        result, out, http = self.run_case(
            [qoder_exchange_ok(), (200, {"campaigns": [pro]})])
        self.assertEqual((result["state"], result["status"]), ("neutral", "暂无可领"))
        self.assertEqual(http.call_count, 2)

    def test_multiple_daily_candidates_are_not_auto_claimed(self):
        result, out, http = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [qoder_campaign(cid="a"), qoder_campaign(cid="b")]}),
        ])
        self.assertEqual((result["state"], result["status"]), ("neutral", "待确认"))
        self.assertEqual(http.call_count, 2)

    def test_future_daily_campaign_reports_not_open(self):
        now = int(time.time() * 1000)
        future = qoder_campaign(startAt=now + 60000, endAt=now + 3660000)
        result, out, _ = self.run_case(
            [qoder_exchange_ok(), (200, {"campaigns": [future]})])
        self.assertEqual((result["state"], result["status"]), ("neutral", "未开放"))

    def test_empty_campaign_list_is_neutral(self):
        result, out, _ = self.run_case(
            [qoder_exchange_ok(), (200, {"showCampaign": False})])
        self.assertEqual((result["state"], result["status"]), ("neutral", "暂无可领"))

    def test_claim_error_message_cannot_leak_secrets(self):
        result, out, _ = self.run_case([
            qoder_exchange_ok(),
            (200, {"campaigns": [qoder_campaign()]}),
            (200, {"data": {"message": f"rejected {QODER_TEST_PAT} Bearer {QODER_TEST_JT}"}}),
        ])
        self.assertEqual((result["state"], result["status"]), ("fail", "运行失败"))
        combined = out + json.dumps(result)
        for secret in (QODER_TEST_PAT, QODER_TEST_JT):
            self.assertNotIn(secret, combined)

    def test_invalid_json_campaigns_is_protocol_failure(self):
        result, out, _ = self.run_case([qoder_exchange_ok(), (200, None)])
        self.assertEqual(result["state"], "fail")
        self.assertIn("格式无法识别", result["detail"])

    def test_quota_403_does_not_reexchange(self):
        result, out, http = self.run_case([
            qoder_exchange_ok(),
            (403, {"data": {"code": "112", "pricingUrl": "https://qoder.com/pricing"}}),
        ])
        self.assertEqual(result["state"], "fail")
        self.assertIn("非登录失效", result["detail"])
        self.assertEqual(sum("/jobToken/exchange" in call.args[1] for call in http.call_args_list), 1)

    def test_success_flow_writes_no_files(self):
        pending = qoder_campaign()
        claimed = qoder_campaign(status="CLAIMED")
        responses = [qoder_exchange_ok(), (200, {"campaigns": [pending]}),
                     (200, {"data": {"status": "CLAIMED", "benefit": {"amount": 100}}}),
                     (200, {"campaigns": [claimed]})]
        with mock.patch.dict(os.environ, qoder_env(), clear=True), \
             mock.patch.object(checkin, "_qoder_http", side_effect=responses), \
             mock.patch.object(checkin, "_qoder_before_reset", return_value=False), \
             mock.patch.object(checkin, "_qoder_quota_total", return_value=None), \
             mock.patch.object(checkin, "_save_json", side_effect=AssertionError("不应写文件")), \
             mock.patch.object(Path, "write_text", side_effect=AssertionError("不应写文件")), \
             mock.patch.object(checkin.os, "replace", side_effect=AssertionError("不应写文件")), \
             contextlib.redirect_stdout(io.StringIO()):
            result = checkin.run_qoder()
        self.assertEqual(result["state"], "pass")


class QoderSummaryAndCliTests(unittest.TestCase):
    def tearDown(self):
        checkin.REPORT_ROWS.clear()

    def test_summary_without_qoder_keeps_two_platform_output(self):
        checkin.add_report("WorkBuddy 签到", "成功", "ok")
        checkin.add_report("Trae 签到", "成功", "ok")
        with tempfile.TemporaryDirectory() as td:
            summary = Path(td) / "summary.md"
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary),
                                              "NOTIFY_WEBHOOK": ""}, clear=False):
                checkin.emit_summary(True, True)
            text = summary.read_text(encoding="utf-8")
        self.assertIn("## WorkBuddy + Trae 每日签到", text)
        self.assertNotIn("Qoder", text)
        self.assertIn("- 结果：成功", text)

    def test_summary_qoder_neutral_is_partial_not_failure(self):
        checkin.add_report("WorkBuddy 签到", "成功", "ok")
        checkin.add_report("Trae 签到", "成功", "ok")
        checkin.add_report("Qoder 签到", "暂无可领", "未发现每日签到活动")
        with tempfile.TemporaryDirectory() as td:
            summary = Path(td) / "summary.md"
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary),
                                              "NOTIFY_WEBHOOK": ""}, clear=False):
                checkin.emit_summary(True, True, qoder={"state": "neutral", "status": "暂无可领",
                                                        "detail": "未发现每日签到活动"})
            text = summary.read_text(encoding="utf-8")
        self.assertIn("## WorkBuddy + Trae + Qoder 每日签到", text)
        self.assertIn("- 结果：部分完成（Qoder 未领取）", text)
        self.assertIn("Qoder 暂无可领", text)
        self.assertNotIn("- 结果：失败", text)

    def test_summary_qoder_failure_fails_overall(self):
        checkin.add_report("Qoder 签到", "鉴权失败", "PAT 无效")
        with tempfile.TemporaryDirectory() as td:
            summary = Path(td) / "summary.md"
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary),
                                              "NOTIFY_WEBHOOK": ""}, clear=False):
                checkin.emit_summary(True, True, qoder={"state": "fail", "status": "鉴权失败",
                                                        "detail": "PAT 无效"})
            text = summary.read_text(encoding="utf-8")
        self.assertIn("- 结果：失败", text)
        self.assertIn("Qoder 运行失败", text)

    def test_main_local_without_qoder_pat_skips_qoder(self):
        with tempfile.TemporaryDirectory() as td:
            summary = Path(td) / "summary.md"
            env = {"GITHUB_STEP_SUMMARY": str(summary), "NOTIFY_WEBHOOK": ""}
            with mock.patch.dict(os.environ, env, clear=True), \
                 mock.patch.object(checkin, "run_workbuddy", return_value=0), \
                 mock.patch.object(checkin, "run_trae", return_value=0), \
                 mock.patch.object(checkin, "_qoder_http") as http, \
                 contextlib.redirect_stdout(io.StringIO()) as out:
                rc = checkin.main([])
            text = summary.read_text(encoding="utf-8")
        self.assertEqual(rc, 0)
        http.assert_not_called()
        self.assertNotIn(QODER_TEST_PAT, out.getvalue() + text)
        self.assertNotIn("## WorkBuddy + Trae + Qoder", text)
        self.assertNotIn("Qoder 签到", text)
        self.assertIn("总结论：WorkBuddy 成功 ｜ Trae 成功", out.getvalue())

    def test_main_local_with_pat_runs_qoder(self):
        with tempfile.TemporaryDirectory() as td:
            summary = Path(td) / "summary.md"
            env = {"QODER_PAT": QODER_TEST_PAT, "GITHUB_STEP_SUMMARY": str(summary),
                   "NOTIFY_WEBHOOK": ""}
            responses = [
                qoder_exchange_ok(),
                (200, {"campaigns": [qoder_campaign(status="CLAIMABLE")]}),
                (200, {"data": {"status": "CLAIMED", "benefit": {"amount": 100}}}),
                (200, {"campaigns": [qoder_campaign(status="CLAIMED")]}),
            ]
            with mock.patch.dict(os.environ, env, clear=True), \
                 mock.patch.object(checkin, "run_workbuddy", return_value=0), \
                 mock.patch.object(checkin, "run_trae", return_value=0), \
                 mock.patch.object(checkin, "_qoder_before_reset", return_value=False), \
                 mock.patch.object(checkin, "_qoder_quota_total", return_value=None), \
                 mock.patch.object(checkin, "_qoder_http", side_effect=responses) as http, \
                 contextlib.redirect_stdout(io.StringIO()) as out:
                rc = checkin.main([])
            text = summary.read_text(encoding="utf-8")
        self.assertEqual(rc, 0)
        self.assertEqual(http.call_count, 4)
        self.assertIn("## WorkBuddy + Trae + Qoder 每日签到", text)
        self.assertIn("- 模式：本地", text)
        self.assertIn("Qoder 成功", text)
        self.assertIn("| Qoder 签到 | 签到成功 |", text)
        combined = out.getvalue() + text
        for secret in (QODER_TEST_PAT, QODER_TEST_JT, "jrt-never-used"):
            self.assertNotIn(secret, combined)

    def test_main_qoder_failure_sets_exit_one(self):
        with tempfile.TemporaryDirectory() as td:
            summary = Path(td) / "summary.md"
            env = {"GITHUB_STEP_SUMMARY": str(summary), "NOTIFY_WEBHOOK": ""}
            failed = {"state": "fail", "status": "鉴权失败", "detail": "PAT 无效"}
            with mock.patch.dict(os.environ, env, clear=False), \
                 mock.patch.object(checkin, "run_workbuddy", return_value=0), \
                 mock.patch.object(checkin, "run_trae", return_value=0), \
                 mock.patch.object(checkin, "run_qoder", return_value=failed), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = checkin.main([])
            text = summary.read_text(encoding="utf-8")
        self.assertEqual(rc, 1)
        self.assertIn("- 结果：失败", text)
        self.assertIn("Qoder 运行失败", text)
        self.assertIn("| Qoder 签到 | 鉴权失败 | PAT 无效 |", text)

    def test_main_qoder_neutral_keeps_exit_zero(self):
        with tempfile.TemporaryDirectory() as td:
            summary = Path(td) / "summary.md"
            env = {"GITHUB_STEP_SUMMARY": str(summary), "NOTIFY_WEBHOOK": ""}
            neutral = {"state": "neutral", "status": "暂无可领", "detail": "未发现每日签到活动"}
            with mock.patch.dict(os.environ, env, clear=False), \
                 mock.patch.object(checkin, "run_workbuddy", return_value=0), \
                 mock.patch.object(checkin, "run_trae", return_value=0), \
                 mock.patch.object(checkin, "run_qoder", return_value=neutral), \
                 contextlib.redirect_stdout(io.StringIO()) as out:
                rc = checkin.main([])
            text = summary.read_text(encoding="utf-8")
        self.assertEqual(rc, 0)
        self.assertIn("部分完成（Qoder 未领取）", text)
        self.assertIn("Qoder 暂无可领", out.getvalue())

    def test_main_qoder_skip_keeps_legacy_summary(self):
        with tempfile.TemporaryDirectory() as td:
            summary = Path(td) / "summary.md"
            env = {"GITHUB_STEP_SUMMARY": str(summary), "NOTIFY_WEBHOOK": ""}
            skipped = {"state": "skip", "status": "未配置", "detail": ""}
            with mock.patch.dict(os.environ, env, clear=False), \
                 mock.patch.object(checkin, "run_workbuddy", return_value=0), \
                 mock.patch.object(checkin, "run_trae", return_value=0), \
                 mock.patch.object(checkin, "run_qoder", return_value=skipped), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = checkin.main([])
            text = summary.read_text(encoding="utf-8")
        self.assertEqual(rc, 0)
        self.assertNotIn("Qoder", text)
        self.assertIn("- 结果：成功", text)

    def test_main_qoder_unexpected_exception_is_sanitized(self):
        with tempfile.TemporaryDirectory() as td:
            summary = Path(td) / "summary.md"
            env = {"GITHUB_STEP_SUMMARY": str(summary), "NOTIFY_WEBHOOK": ""}
            with mock.patch.dict(os.environ, env, clear=False), \
                 mock.patch.object(checkin, "run_workbuddy", return_value=0), \
                 mock.patch.object(checkin, "run_trae", return_value=0), \
                 mock.patch.object(checkin, "run_qoder",
                                   side_effect=RuntimeError(f"leak {QODER_TEST_PAT}")), \
                 contextlib.redirect_stdout(io.StringIO()) as out:
                rc = checkin.main([])
            text = summary.read_text(encoding="utf-8")
        self.assertEqual(rc, 1)
        self.assertNotIn(QODER_TEST_PAT, out.getvalue() + text)
        self.assertIn("Qoder 模块异常（RuntimeError）", text)


if __name__ == "__main__":
    unittest.main()
