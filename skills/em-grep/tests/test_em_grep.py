"""Unit tests for em-grep helpers (no client, no network, no real data).

Run with: python -m pytest tests -q
"""

import argparse
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL / "scripts"))

import em_grep  # noqa: E402


def test_decrypt_known_vector():
    # AES-256-CTR, key=sha256("weaveremobilepc"), IV bytes = b"0123456789abcdef"
    hex_text = "0123456789abcdef96bc4598b561d575435347a4bfdf6f1c8f55c699babf9983"
    assert em_grep.em_decrypt(hex_text) == '{"hello":"世界","n":1}'


def test_redact_masks_secret_like_keys():
    data = {
        "password": "p",
        "access_token": "t",
        "cookieValue": "c",
        "name": "keep",
        "tokenCount": 3,
        "tokenList": ["a", "b"],
        "nested": [{"secret": "s", "ok": "v"}],
    }
    out = em_grep.redact(data)
    assert out["password"] == "<redacted>"
    assert out["access_token"] == "<redacted>"
    assert out["cookieValue"] == "<redacted>"
    assert out["tokenCount"] == "<redacted>"
    assert out["tokenList"] == "<redacted>"
    assert out["name"] == "keep"
    assert out["nested"][0]["secret"] == "<redacted>"
    assert out["nested"][0]["ok"] == "v"


def test_redact_masks_nested_json_strings():
    inner = json.dumps({"account": "a", "password": "p", "keep": "k"}, ensure_ascii=False)
    out = em_grep.redact({"blob": inner})
    parsed = json.loads(out["blob"])
    assert parsed["password"] == "<redacted>"
    assert parsed["keep"] == "k"
    out2 = em_grep.redact({"cn-login-remembered": inner})
    assert out2["cn-login-remembered"] == "<redacted>"


def test_normalize_base_accepts_common_forms():
    assert em_grep.normalize_base("https://em.example.test") == "https://em.example.test/emp"
    assert em_grep.normalize_base("https://em.example.test/emweb") == "https://em.example.test/emp"
    assert em_grep.normalize_base("https://em.example.test/emp/") == "https://em.example.test/emp"


def _make_client(root: Path, server="https://em.example.test"):
    (root / "sqlite3").mkdir(parents=True)
    con = sqlite3.connect(root / "sqlite3" / "em7.db")
    con.execute("create table urls(url text, lastLoginTime integer)")
    con.execute("insert into urls values(?, 2)", (server,))
    con.commit()
    con.close()
    uf = root / "User Files"
    uf.mkdir()
    base = {"domains": [{"url": server, "users": [
        {"base_user_id": "12680", "base_user_name": "tester", "access_token": "tok"}]}]}
    (uf / "base.json").write_text(_encrypt(json.dumps(base)), encoding="utf-8")


def test_root_discovery_and_base_binding():
    with tempfile.TemporaryDirectory() as td:
        os.environ["APPDATA"] = td
        root = Path(td) / "SomeClient"
        _make_client(root)

        assert em_grep.discover_roots(td) == [str(root)]
        assert em_grep.resolve_root(str(root)) == os.path.realpath(str(root))
        assert em_grep.trusted_base(str(root)) == "https://em.example.test/emp"
        # Same host is accepted, another host or plain HTTP is refused.
        assert em_grep.trusted_base(str(root), "https://em.example.test/emweb") == "https://em.example.test/emp"
        for bad in ("https://evil.example.test", "http://em.example.test"):
            try:
                em_grep.trusted_base(str(root), bad)
            except SystemExit:
                pass
            else:
                raise AssertionError("expected SystemExit for " + bad)


def test_explicit_root_limited_to_appdata():
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
        os.environ["APPDATA"] = td
        _make_client(Path(outside) / "Client")
        try:
            em_grep.resolve_root(str(Path(outside) / "Client"))
        except SystemExit:
            pass
        else:
            raise AssertionError("root outside APPDATA must be refused")


def test_local_reads_only_current_server_and_skips_login():
    with tempfile.TemporaryDirectory() as td:
        os.environ["APPDATA"] = td
        root = Path(td) / "Client"
        _make_client(root)
        current = root / "User Files" / "https-em.example.test" / "12680"
        current.mkdir(parents=True)
        (root / "User Files" / "https-em.example.test" / "login.json").write_text(
            _encrypt('{"password":"p"}'), encoding="utf-8")
        (root / "User Files" / "https-em.example.test" / "99999").mkdir()
        (root / "User Files" / "https-em.example.test" / "99999" / "system.json").write_text(
            _encrypt('{"name":"other user"}'), encoding="utf-8")
        (current / "system.json").write_text(_encrypt('{"fontSize":"2","secret_note":"x"}'), encoding="utf-8")

        out = Path(td) / "out.json"
        em_grep.cmd_local(argparse.Namespace(root=str(root), base=None, out=str(out)))
        data = json.loads(out.read_text(encoding="utf-8"))
        assert list(data.keys()) == ["system.json"]
        assert data["system.json"]["fontSize"] == "2"
        assert "secret_note" not in data["system.json"]


def test_fmt_msg_marks_media_and_keeps_text():
    msg = {"fromUserId": "u1", "sendTime": 1700000000000, "opBody": {"content": "hi", "msgType": 1}}
    assert em_grep.fmt_msg(msg).endswith("u1: hi")
    msg2 = {"fromUserId": "u2", "sendTime": 1700000000000, "opBody": {"content": "f.bin", "msgType": 6}}
    assert "[文件]" in em_grep.fmt_msg(msg2)


def test_bind_response_requires_exact_jid_and_iq():
    jid = "u|d"
    good = ('<iq type="result" id="bind_1"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind">'
            "<jid>u|d@weaver/pc</jid></bind></iq>")
    assert em_grep.check_bind_response(good, jid, "weaver", "pc")
    bads = [
        good.replace("<iq", "<notiq").replace("</iq>", "</notiq>"),
        good.replace("weaver", "evil"),
        good.replace("/pc", "/other"),
        good.replace('id="bind_1"', 'id="bind_2"'),
        good.replace('type="result"', 'type="get"'),
        good.replace("urn:ietf:params:xml:ns:xmpp-bind", "urn:evil"),
        '<iq type="result" id="bind_1"><bind><jid>u|d@weaver/pc</jid></bind></iq>',
        '<message type="result" id="bind_1"><jid>u|d@weaver/pc</jid></message>',
    ]
    for bad in bads:
        try:
            em_grep.check_bind_response(bad, jid, "weaver", "pc")
        except em_grep.ProtocolError:
            pass
        else:
            raise AssertionError("bad bind response accepted: " + bad)


def test_validate_im_target_requires_encryption_and_private_host():
    base = {"pc_encrypt": "1", "pc_port": "5222", "msg_token": "t", "msg_udid": "u", "msg_user_id": "1"}
    cfg = dict(base, pc_api_ip="10.0.0.5")
    assert em_grep.validate_im_target(cfg, "em.example.test") == "wss://10.0.0.5:5222/ws/"
    cfg = dict(base, pc_api_ip="em.example.test")
    assert em_grep.validate_im_target(cfg, "em.example.test").startswith("wss://em.example.test:")
    for bad in (dict(base, pc_api_ip="10.0.0.5", pc_encrypt="0"),
                dict(base, pc_api_ip="8.8.8.8"),
                dict(base, pc_api_ip="10.0.0.5", pc_port="0"),
                dict(base, pc_api_ip="bad host")):
        try:
            em_grep.validate_im_target(bad, "em.example.test")
        except em_grep.ProtocolError:
            pass
        else:
            raise AssertionError("expected ProtocolError")


def test_write_out_refuses_overwrite_and_skill_dir():
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "a.json"
        em_grep.write_out(str(p), {"x": 1})
        try:
            em_grep.write_out(str(p), {"x": 2})
        except SystemExit:
            pass
        else:
            raise AssertionError("overwrite must be refused without --force")
        try:
            em_grep.write_out(str(Path(em_grep.__file__).resolve().parent / "x.json"), {})
        except SystemExit:
            pass
        else:
            raise AssertionError("writing inside the skill directory must be refused")


def test_out_path_rejects_alternate_data_stream():
    with tempfile.TemporaryDirectory() as td:
        try:
            em_grep.validate_out_path(os.path.join(td, "file.txt:stream"), td)
        except SystemExit as exc:
            assert "alternate data stream" in str(exc)
        else:
            raise AssertionError("ADS path must be refused")


def test_msgget_rejects_credential_only_response():
    client = em_grep.EmHTTP("t", "https://em.example.test/emp")
    client._request = lambda *a, **k: {"errcode": 0, "access_token": "secret"}
    try:
        client.msg_get(["1"])
    except em_grep.ProtocolError:
        pass
    else:
        raise AssertionError("credential-only response must be refused")
    client._request = lambda *a, **k: {"errcode": 0, "msgList": [{"msgId": "1"}]}
    assert client.msg_get(["1"]) == [{"msgId": "1"}]


def test_sanitize_message_drops_credentials():
    m = {"msgId": "1", "content": "hi", "access_token": "secret",
         "opBody": {"content": "hi", "msgType": 1, "access_token": "secret"}}
    out = em_grep.sanitize_message(m)
    assert out["msgId"] == "1" and out["content"] == "hi"
    assert "access_token" not in out
    assert "access_token" not in out["opBody"]
    assert em_grep.sanitize_total(-1) is None
    assert em_grep.sanitize_total(3) == 3


def test_sanitize_message_type_and_extra_rules():
    out = em_grep.sanitize_message({"msgId": "1", "content": {"x": 1},
                                    "extra": {"access_token": "x", "senderid": "u"}})
    assert out["msgId"] == "1"
    assert "content" not in out
    assert out["extra"] == {"senderid": "u"}
    logo = em_grep.sanitize_conversation({"targetid": "u1", "targetname": {"x": 1}})
    assert logo == {"targetid": "u1"}


def test_msgget_credential_mapping_and_empty_list():
    client = em_grep.EmHTTP("t", "https://em.example.test/emp")
    client._request = lambda *a, **k: {"errcode": 0, "data": {"access_token": "x", "password": "y"}}
    try:
        client.msg_get(["1"])
    except em_grep.ProtocolError:
        pass
    else:
        raise AssertionError("credential-only data mapping must be refused")
    client._request = lambda *a, **k: {"errcode": 0, "msgList": []}
    assert client.msg_get(["1"]) == []
    client._request = lambda *a, **k: {"errcode": 0, "msgList": [{"msgId": "2", "content": "x"}]}
    try:
        client.msg_get(["1"])
    except em_grep.ProtocolError:
        pass
    else:
        raise AssertionError("unrequested message id must be refused")
    client._request = lambda *a, **k: {"errcode": 0, "data": {"1": {"msgId": "2", "content": "x"}}}
    try:
        client.msg_get(["1"])
    except em_grep.ProtocolError:
        pass
    else:
        raise AssertionError("mapping key/id mismatch must be refused")


def test_msgget_rejects_conflicting_id_aliases():
    client = em_grep.EmHTTP("t", "https://em.example.test/emp")
    cases = [
        {"errcode": 0, "msgList": [{"msgId": "1", "msgid": "2", "content": "x"}]},
        {"errcode": 0, "data": {"1": {"msgId": "1", "id": "2", "content": "x"}}},
        {"errcode": 0, "data": {"msgId": "1", "id": "2", "content": "x"}},
    ]
    for payload in cases:
        client._request = lambda *a, **k: payload
        try:
            client.msg_get(["1"])
        except em_grep.ProtocolError:
            pass
        else:
            raise AssertionError("conflicting id aliases must be refused: " + str(payload))
    client._request = lambda *a, **k: {"errcode": 0, "data": {"id": "1", "content": "x"}}
    out = client.msg_get(["1"])
    assert out["msgId"] == "1" and "id" not in out


def test_nested_body_id_is_not_exported():
    out = em_grep.sanitize_message({"msgId": "1", "opBody": {"id": "2", "msgId": "3", "content": "x"}})
    assert out["msgId"] == "1"
    assert out["opBody"] == {"content": "x"}
    client = em_grep.EmHTTP("t", "https://em.example.test/emp")
    client._request = lambda *a, **k: {"errcode": 0, "msgList": [
        {"msgId": "1", "opBody": {"id": "2", "content": "x"}}]}
    out = client.msg_get(["1"])
    assert out[0]["msgId"] == "1" and "msgId" not in out[0]["opBody"]


def test_extra_does_not_carry_message_ids():
    out = em_grep.sanitize_message({"msgId": "1", "extra": {"msgId": "2", "senderid": "u"}})
    assert out["extra"] == {"senderid": "u"}
    out = em_grep.sanitize_message({"msgId": "1", "opBody": {
        "content": "x", "extra": '{"msgid":"2","senderid":"u"}'}})
    assert out["opBody"]["extra"] == {"senderid": "u"}
    client = em_grep.EmHTTP("t", "https://em.example.test/emp")
    client._request = lambda *a, **k: {"errcode": 0, "msgList": [
        {"msgId": "1", "extra": {"msgId": "2", "senderid": "u"}}]}
    out = client.msg_get(["1"])
    assert out[0]["extra"] == {"senderid": "u"}


def test_fmt_msg_uses_sanitized_extra_dict():
    m = {"sendTime": 1700000000000, "opBody": {"content": "hi", "extra": {"senderid": "u9"}}}
    assert "u9:" in em_grep.fmt_msg(m)


def test_out_path_rejects_unc_before_filesystem():
    try:
        em_grep.validate_out_path(r"\\server\share\x.json")
    except SystemExit as exc:
        assert "UNC" in str(exc)
    else:
        raise AssertionError("UNC must be refused")


def test_time_and_dedupe_helpers():
    m = {"opBody": {"sendTime": 1700000000000}}
    assert em_grep.msg_time(m) == 1700000000000
    assert em_grep.msg_key({"msgId": "1"}) == "1"
    assert em_grep.msg_key({"content": "no id"}) is None
    assert em_grep.parse_day("2026-11-01") < em_grep.parse_day("2026-11-01", end=True)


def _encrypt(plain: str, iv: bytes = b"0123456789abcdef") -> str:
    import hashlib

    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key = hashlib.sha256(b"weaveremobilepc").digest()
    enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    ct = enc.update(plain.encode("utf-8")) + enc.finalize()
    return iv.decode("ascii") + ct.hex()

# ==================== OA 邮件只读通道（全合成数据，零网络/零真实客户端） ====================

import email.message
import email.policy
import json as _json
from urllib.parse import urlparse as _urlparse, parse_qs as _parse_qs

SYN_TOKEN = "SYNTH-EM-TOKEN-9f8e7d6c5b4a-NOT-REAL"


def _mk_eml(subject, body_plain=None, body_html=None, att_name=None, att_bytes=b"SYNTH-BYTES"):
    msg = email.message.EmailMessage()
    msg["From"] = "测试发件人 <sender.synthetic@example.test>"
    msg["To"] = "me.synthetic@example.test"
    msg["Subject"] = subject
    msg["Date"] = "Fri, 25 Dec 2026 09:50:17 +0800"
    if body_html is not None:
        msg.add_alternative(body_html, subtype="html")
    else:
        msg.set_content(body_plain or "synthetic body")
    if att_name:
        msg.add_attachment(att_bytes, maintype="application", subtype="octet-stream", filename=att_name)
    return msg.as_bytes(policy=email.policy.SMTP)


def _mk_row(mid, subject, sender, date_s, status=1, folderid="0"):
    return {
        "id": str(mid), "subject": subject, "senddate": date_s, "status": status,
        "flagSpan": {"labelId": "已读" if status == 1 else "未读", "className": "Rr" if status == 1 else "Ru"},
        "sendfromSpan": {"realName": sender, "userId": "100"},
        "folderid": str(folderid), "hasAttachment": 0, "isInternal": 1, "starred": 0, "waitdeal": 0,
    }


class FakeOaTransport:
    def __init__(self, pages, emls, download_url_override=None):
        # pages: dict[int, dict] page_num -> tableBean fields
        self.pages = pages
        self.emls = emls
        self.download_url_override = download_url_override
        self.calls = []
        self.http_calls = []

    def __call__(self, method, url, headers, max_bytes):
        self.calls.append((method, url, dict(headers)))
        assert method == "GET", "OA mail transport must only use GET"
        assert headers.get("emheadercode") == SYN_TOKEN
        assert headers.get("userheaderuserid") == "12680"
        path = _urlparse(url).path
        self.http_calls.append(path)
        forbidden = {"setreadstatus", "deleteemail", "send", "mailview", "mailcontentview"}
        for bad in forbidden:
            assert bad not in path.lower(), f"forbidden endpoint called: {path}"
        if path == "/api/email/list/allList":
            q = _parse_qs(_urlparse(url).query)
            pg = int(q.get("current", ["1"])[0])
            tb = self.pages.get(pg, {"current": pg, "total": 0, "datas": []})
            if "subject" in q and self.pages.get("filter_subject", True):
                kw = q["subject"][0]
                filtered = [r for r in tb.get("datas", []) if kw in r.get("subject", "")]
                tb = dict(tb, datas=filtered, total=len(filtered))
            return 200, _json.dumps({"status": "1", "tableBean": tb}).encode("utf-8")
        if path == "/api/email/export/eml":
            q = _parse_qs(_urlparse(url).query)
            mid = q.get("mailIds", [""])[0]
            dl = self.download_url_override if self.download_url_override is not None else (
                f"/weaver/weaver.email.FileDownloadLocation?download=1&downfiletype=eml&mailId={mid}")
            return 200, _json.dumps({"status": "1", "downloadUrl": dl}).encode("utf-8")
        if path == "/weaver/weaver.email.FileDownloadLocation":
            q = _parse_qs(_urlparse(url).query)
            mid = q.get("mailId", [""])[0]
            return 200, self.emls.get(mid, b"")
        raise AssertionError("unexpected OA path: " + path)


def _mail_args(**kw):
    base = dict(
        cmd="mail", root=None, base=None, out=None, print_content=False, json=False,
        token_file=None, cdp=None, oa_base=None, folder="inbox", folderid=None, mail_ids=None,
        body=False, body_limit=50, subject="", mail_status=None, save_attachments=None,
        max=100, start=None, end=None, keyword="", sender="", target=None,
    )
    base.update(kw)
    return argparse.Namespace(**base)


def _patch_mail_identity(monkeypatch, tmp_path):
    monkeypatch.setattr(em_grep, "client_access_token", lambda root, base: SYN_TOKEN)
    monkeypatch.setattr(em_grep, "client_identity", lambda root, base: (SYN_TOKEN, "12680", "合成用户"))
    monkeypatch.setattr(em_grep, "discover_oa_origin", lambda em_base, token: "https://oa.example.test")
    monkeypatch.setattr(em_grep, "_SKILL_DIR", tmp_path / "skill-dir")


def test_oa_allowlist_blocks_write_and_read_marking_paths():
    ft = FakeOaTransport({}, {})
    cli = em_grep.OaMailHTTP(SYN_TOKEN, "12680", "https://oa.example.test", transport=ft)
    for bad_path in ("/api/email/base/setReadStatus", "/api/email/base/deleteEmail", "/api/email/base/send",
                     "/api/email/view/mailView", "/api/email/view/mailContentView"):
        try:
            cli._get_url("https://oa.example.test" + bad_path + "?mailIds=1")
            raise AssertionError("must refuse " + bad_path)
        except em_grep.ProtocolError:
            pass
    assert ft.calls == []


def test_normalize_oa_origin_https_only_and_no_credentials():
    assert em_grep.normalize_oa_origin("https://OA.Example.test:8443/spa") == "https://oa.example.test:8443"
    for bad in ("http://oa.example.test", "https://user:pw@oa.example.test", "ftp://oa.example.test"):
        try:
            em_grep.normalize_oa_origin(bad)
            raise AssertionError("should reject " + bad)
        except em_grep.ProtocolError:
            pass


def test_mail_multi_page_scan_dedup_and_local_filters(monkeypatch, tmp_path, capsys):
    _patch_mail_identity(monkeypatch, tmp_path)
    p1 = [_mk_row(1, "差旅费报销通知", "张三", "2026-12-25 10:00:00", status=1),
          _mk_row(2, "差旅费补充说明", "李四", "2026-12-20 10:00:00", status=0)]
    p2 = [_mk_row(2, "差旅费补充说明", "李四", "2026-12-20 10:00:00", status=0),
          _mk_row(3, "食堂问卷", "汤颖", "2026-12-24 09:00:00", status=1)]
    ft = FakeOaTransport({1: {"current": 1, "total": 3, "datas": p1},
                          2: {"current": 2, "total": 3, "datas": p2}}, {})
    em_grep.cmd_mail(_mail_args(max=20), None, "https://em.example.test/emp", transport=ft)
    # 默认未给 --out/--print 不打印正文或主题
    out = capsys.readouterr().out
    assert "差旅费" not in out and "汤颖" not in out

    out_file = tmp_path / "res.json"
    em_grep.cmd_mail(_mail_args(max=20, out=str(out_file), mail_status="unread"), None, "https://em.example.test/emp", transport=ft)
    data = _json.loads(out_file.read_text(encoding="utf-8"))
    ids = [m["mail_id"] for m in data["mails"]]
    assert ids == ["2"], ids
    assert data["meta"]["partial"] is False

    # 日期与发件人过滤
    out_file2 = tmp_path / "res2.json"
    em_grep.cmd_mail(_mail_args(max=20, out=str(out_file2), start="2026-12-24", end="2026-12-25"), None,
                     "https://em.example.test/emp", transport=ft)
    data2 = _json.loads(out_file2.read_text(encoding="utf-8"))
    assert sorted(m["mail_id"] for m in data2["mails"]) == ["1", "3"]

    # 服务端分页截断 partial=True
    out_file3 = tmp_path / "res3.json"
    em_grep.cmd_mail(_mail_args(max=1, out=str(out_file3)), None, "https://em.example.test/emp", transport=ft)
    data3 = _json.loads(out_file3.read_text(encoding="utf-8"))
    assert data3["meta"]["partial"] is True
    for method, _, _ in ft.calls:
        assert method == "GET"


def test_mail_html_body_parsed_clean_and_out_refuses_overwrite(monkeypatch, tmp_path, capsys):
    _patch_mail_identity(monkeypatch, tmp_path)
    eml = _mk_eml("HTML测试主题", body_html="<html><style>p{color:red}</style><script>bad()</script><p>第一段正文</p><br>第二段 &amp; 符号</html>",
                  att_name="demo.pdf", att_bytes=b"PDF-SYNTH")
    ft = FakeOaTransport({}, {"101": eml})
    f1 = tmp_path / "full.json"
    args = _mail_args(mail_ids="101", out=str(f1))
    em_grep.cmd_mail(args, None, "https://em.example.test/emp", transport=ft)
    stdout = capsys.readouterr().out
    assert "HTML测试主题" not in stdout and "第一段" not in stdout and SYN_TOKEN not in stdout
    raw_text = f1.read_text(encoding="utf-8")
    assert SYN_TOKEN not in raw_text and "_data" not in raw_text
    m = _json.loads(raw_text)["mails"][0]
    assert "第一段正文" in m["body"] and "第二段 & 符号" in m["body"] and "bad()" not in m["body"]
    assert m["attachments"] == [{"name": "demo.pdf", "size": len(b"PDF-SYNTH"), "content_type": "application/octet-stream"}]

    # 覆盖保护：--out 已存在必须拒绝
    try:
        em_grep.cmd_mail(_mail_args(mail_ids="101", out=str(f1)), None, "https://em.example.test/emp", transport=ft)
        raise AssertionError("existing --out must be refused")
    except SystemExit:
        pass


def test_mail_evil_download_url_rejected_without_sending_token(monkeypatch, tmp_path):
    _patch_mail_identity(monkeypatch, tmp_path)
    eml = _mk_eml("s", body_plain="b")
    for evil in ("https://evil.example.com/weaver/weaver.email.FileDownloadLocation?mailId=101",
                 "https://oa.example.test/api/email/base/deleteEmail?mailIds=101",
                 "/api/email/base/setReadStatus?mailIds=101"):
        ft = FakeOaTransport({}, {"101": eml}, download_url_override=evil)
        try:
            em_grep.cmd_mail(_mail_args(mail_ids="101", print_content=True), None, "https://em.example.test/emp", transport=ft)
            raise AssertionError("evil downloadUrl must be rejected: " + evil)
        except em_grep.ProtocolError:
            pass
        # 只允许调用 export/eml 请求 JSON，绝不对恶意地址发带 token 的下载请求
        for _, url, headers in ft.calls:
            assert _urlparse(url).netloc == "oa.example.test", url
            assert _urlparse(url).path in ("/api/email/export/eml",), url


def test_mail_save_attachments_sanitized_and_no_overwrite(monkeypatch, tmp_path):
    _patch_mail_identity(monkeypatch, tmp_path)
    eml = _mk_eml("att", body_plain="body", att_name="../../evil.txt", att_bytes=b"FIRST-CONTENT")
    ft = FakeOaTransport({}, {"55": eml})
    att_dir = tmp_path / "saved"
    em_grep.cmd_mail(_mail_args(mail_ids="55", print_content=True, save_attachments=str(att_dir)), None,
                     "https://em.example.test/emp", transport=ft)
    files1 = list(att_dir.iterdir())
    assert len(files1) == 1
    assert files1[0].name.startswith("m55_") and files1[0].read_bytes() == b"FIRST-CONTENT"
    assert "/" not in files1[0].name and chr(92) not in files1[0].name

    em_grep.cmd_mail(_mail_args(mail_ids="55", print_content=True, save_attachments=str(att_dir)), None,
                     "https://em.example.test/emp", transport=ft)
    files2 = sorted(p.name for p in att_dir.iterdir())
    assert len(files2) == 2  # 不覆盖第一份，生成不冲突新名
    assert files1[0].read_bytes() == b"FIRST-CONTENT"


def test_mail_oa_base_cross_host_and_http_rejected(monkeypatch, tmp_path):
    _patch_mail_identity(monkeypatch, tmp_path)
    ft = FakeOaTransport({}, {})
    try:
        em_grep.cmd_mail(_mail_args(oa_base="https://other.example.test", print_content=True), None,
                         "https://em.example.test/emp", transport=ft)
        raise AssertionError("cross-host oa-base must be rejected")
    except SystemExit:
        pass
    try:
        em_grep.cmd_mail(_mail_args(oa_base="http://oa.example.test", print_content=True), None,
                         "https://em.example.test/emp", transport=ft)
        raise AssertionError("http oa-base must be rejected")
    except em_grep.ProtocolError:
        pass
    assert ft.calls == []


def test_mail_partial_body_scan_flag_honest(monkeypatch, tmp_path, capsys):
    _patch_mail_identity(monkeypatch, tmp_path)
    rows = [_mk_row(i, f"主题{i}", "发送人", "2026-12-25 10:00:00", status=1) for i in range(1, 7)]
    emls = {str(i): _mk_eml(f"主题{i}", body_plain="共同正文词 BODY-KEY") for i in range(1, 7)}
    ft = FakeOaTransport({1: {"current": 1, "total": 6, "datas": rows}}, emls)
    f = tmp_path / "b.json"
    em_grep.cmd_mail(_mail_args(body=True, keyword="BODY-KEY", body_limit=2, out=str(f)), None,
                     "https://em.example.test/emp", transport=ft)
    d = _json.loads(f.read_text(encoding="utf-8"))
    assert d["meta"]["scanned_bodies"] == 2
    assert d["meta"]["partial"] is True
    assert d["meta"]["count"] == 2
    for m in d["mails"]:
        assert "body" in m and m["mail_id"]


def test_main_mail_dispatch_never_opens_xmpp(monkeypatch, tmp_path, capsys):
    _patch_mail_identity(monkeypatch, tmp_path)
    # main() 内部会调 discover_root/resolve_root/trusted_base，mock 成固定值
    monkeypatch.setattr(em_grep, "resolve_root", lambda explicit=None: str(tmp_path / "root"))
    monkeypatch.setattr(em_grep, "trusted_base", lambda root, override=None: "https://em.example.test/emp")
    monkeypatch.setattr(em_grep, "validate_out_path", lambda p, r=None: p)
    monkeypatch.setattr(em_grep, "EmXMPP", lambda *a, **k: (_ for _ in ()).throw(AssertionError("XMPP must not be used")))

    rows = [_mk_row(11, "纯HTTP邮件", "发件人", "2026-12-25 11:00:00")]
    emls = {"11": _mk_eml("纯HTTP邮件", body_plain="正文")}
    ft = FakeOaTransport({1: {"current": 1, "total": 1, "datas": rows}}, emls)
    orig_client = em_grep.OaMailHTTP
    monkeypatch.setattr(em_grep, "OaMailHTTP", lambda token, uid, origin, transport=None: orig_client(token, uid, origin, transport=ft))
    monkeypatch.setattr(sys, "argv", ["em_grep.py", "mail", "--id", "11", "--print"])
    rc = em_grep.main()
    out = capsys.readouterr().out
    assert rc is None
    assert "正文" in out and SYN_TOKEN not in out



def test_oa_redirect_rejection_locked(monkeypatch):
    from urllib.error import HTTPError
    from urllib.request import Request

    class FakeOpener:
        def open(self, req, timeout=None):
            raise HTTPError(req.full_url, 302, "Found", {}, None)

    monkeypatch.setattr(em_grep, "build_opener", lambda *a, **k: FakeOpener())
    try:
        em_grep.http_open(Request("https://oa.example.test/weaver/weaver.email.FileDownloadLocation?mailId=1"), 5)
        raise AssertionError("3xx redirect must be refused")
    except em_grep.ProtocolError:
        pass


def test_pagination_echo_anomaly_sets_partial(monkeypatch, tmp_path, capsys):
    _patch_mail_identity(monkeypatch, tmp_path)

    # 模拟异常服务端：回显 current 恒为 1，但按请求参数 current 给不同数据
    def transport(method, url, headers, max_bytes):
        from urllib.parse import parse_qs, urlparse
        pg = int(parse_qs(urlparse(url).query).get("current", ["1"])[0])
        row = _mk_row(100 + pg, f"页{pg}邮件", "张三", "2026-12-25 10:00:00")
        return 200, _json.dumps({"status": "1", "tableBean": {
            "current": 1, "total": 50, "datas": [row]}}).encode("utf-8")

    f = tmp_path / "anom.json"
    em_grep.cmd_mail(_mail_args(max=10, out=str(f)), None, "https://em.example.test/emp", transport=transport)
    d = _json.loads(f.read_text(encoding="utf-8"))
    assert d["meta"]["pagination_anomaly"] is True
    assert d["meta"]["partial"] is True
    assert d["meta"]["count"] <= 10


def test_pagination_totalpage_and_bool_total_ignored(monkeypatch, tmp_path):
    _patch_mail_identity(monkeypatch, tmp_path)
    rows_pages = {
        1: [_mk_row(1, "a", "s", "2026-12-25 09:00:00")],
        2: [_mk_row(2, "b", "s", "2026-12-25 10:00:00")],
        3: [_mk_row(3, "c", "s", "2026-12-25 11:00:00")],
    }

    def transport(method, url, headers, max_bytes):
        from urllib.parse import parse_qs, urlparse
        pg = int(parse_qs(urlparse(url).query).get("current", ["1"])[0])
        return 200, _json.dumps({"status": "1", "tableBean": {
            "current": pg, "total": True, "totalPage": 3, "datas": rows_pages.get(pg, [])}}).encode("utf-8")

    f = tmp_path / "tp.json"
    em_grep.cmd_mail(_mail_args(max=10, out=str(f)), None, "https://em.example.test/emp", transport=transport)
    d = _json.loads(f.read_text(encoding="utf-8"))
    assert [m["mail_id"] for m in d["mails"]] == ["1", "2", "3"]
    assert d["meta"]["partial"] is False and d["meta"]["total_server"] is None


def test_discover_oa_origin_malformed_sysinfo(monkeypatch):
    class FakeHttp:
        payload = {}
        def __init__(self, token, base):
            pass
        def _request(self, path, timeout=None):
            return self.payload

    monkeypatch.setattr(em_grep, "EmHTTP", FakeHttp)
    for bad_sys in (123, ["not-a-dict"], [{"sysurl": "http://insecure.example.test"}]):
        FakeHttp.payload = {"errcode": 0, "sys_info": bad_sys}
        try:
            em_grep.discover_oa_origin("https://em.example.test/emp", SYN_TOKEN)
            raise AssertionError("malformed sys_info must fail cleanly: " + repr(bad_sys))
        except em_grep.ProtocolError:
            pass


def test_save_attach_dir_rejects_drive_relative_and_unc(tmp_path):
    if os.name == "nt":
        for bad in ("C:foo", r"\\networkshare\atts", str(tmp_path / "missing_parent" / "sub")):
            try:
                em_grep._validate_attach_dir(bad, None)
                raise AssertionError("should refuse attach dir: " + bad)
            except SystemExit:
                pass


def test_missing_senddate_excluded_by_date_filter(monkeypatch, tmp_path):
    _patch_mail_identity(monkeypatch, tmp_path)
    rows = [_mk_row(1, "有日期", "s", "2026-12-25 10:00:00"), _mk_row(2, "无日期", "s", "")]
    ft = FakeOaTransport({1: {"current": 1, "total": 2, "datas": rows}}, {})
    f = tmp_path / "d.json"
    em_grep.cmd_mail(_mail_args(start="2026-12-24", out=str(f)), None, "https://em.example.test/emp", transport=ft)
    d = _json.loads(f.read_text(encoding="utf-8"))
    assert [m["mail_id"] for m in d["mails"]] == ["1"]
