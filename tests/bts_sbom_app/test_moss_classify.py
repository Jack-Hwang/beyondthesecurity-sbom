# -*- coding: utf-8 -*-
"""moss_classify.py: the modified-OSS (mOSS) 4-class reuse classifier ([5-4] 오픈소스 점검 lecture,
CENTRIS taxonomy, clean-room) wired as the moss-classify CLI verb.
AC: BSA-AC-1590.

계약: vendored 트리와 upstream 트리를 파일별로 짝지어(상대 경로) 정규화 라인 유사도로 4분류한다 —
바이트 동일=등일 복제, >=0.85=부분 복제+코드 수정, 0.5..0.85=부분 복제, <0.5+공유 흔적=복제&구조 변경.
트리 판정은 라인 가중 다수결, 짝 없는 파일은 데이터로 세고, 없는 트리는 not_present(정직).
분류는 재사용 구조의 측정일 뿐 법적 판정이 아님을 리포트가 명시한다.
"""
import os

from bts_sbom_app.cli import main
from bts_sbom_app.moss_classify import classify, write_report

FILES = {
    # upstream originals
    "upstream/identical.c": "int add(int a, int b) {\n    return a + b;\n}\n\nint sub(int a, int b) {\n    return a - b;\n}\n\nint mul(int a, int b) {\n    return a * b;\n}\n",
    "upstream/parser.c": "void parser_init(parser_t *p) {\n    p->pos = 0;\n    p->len = 0;\n    p->depth = 0;\n    p->flags = 0;\n    p->err = NULL;\n    p->buf = NULL;\n    p->next = NULL;\n}\n",
    "upstream/net.c": "int connect_tcp(host, port) {\n    socket_open();\n    socket_bind();\n    socket_listen();\n    socket_accept();\n    tls_handshake();\n    return 0;\n}\n\nint udp_send(buf, len) {\n    socket_sendto();\n    return 0;\n}\n\nint dns_resolve(name) {\n    return dns_lookup();\n}\n",
    "upstream/crypto.c": "void aes_key_schedule(ctx, key) {\n    expand_key_rounds(ctx, key);\n}\n\nvoid aes_encrypt_block(ctx, out, in) {\n    subst_bytes(ctx, out, in);\n    shift_rows(ctx);\n    mix_columns(ctx);\n}\n",
    # the vendored copy: identical + modified + partial + restructured versions of each
    "vendored/identical.c": "int add(int a, int b) {\n    return a + b;\n}\n\nint sub(int a, int b) {\n    return a - b;\n}\n\nint mul(int a, int b) {\n    return a * b;\n}\n",
    "vendored/parser.c": "void parser_init(parser_t *p) {\n    p->pos = 0;\n    p->len = 0;\n    p->depth = 0;\n    p->flags = 1;\n    p->err = NULL;\n    p->buf = NULL;\n    p->next = NULL;\n}\n",
    "vendored/net.c": "int connect_tcp(host, port) {\n    socket_open();\n    socket_bind();\n    socket_listen();\n    socket_accept();\n    return 0;\n}\n",
    "vendored/crypto.c": "void aes_encrypt_block(ctx, out, in) {\n    mix_columns(ctx);\n    subst_bytes(ctx, out, in);\n    shift_rows(ctx);\n}\n\nvoid aes_key_schedule(ctx, key) {\n    expand_key_rounds(ctx, key);\n}\n",
}


def _make(root: str) -> None:
    for rel, text in FILES.items():
        p = os.path.join(root, rel.replace("/", os.sep))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)


def test_four_classes_are_measured_per_file(tmp_path):
    root = str(tmp_path / "tree")
    _make(root)
    r = classify(os.path.join(root, "vendored"), os.path.join(root, "upstream"))
    assert r["status"] == "measured" and r["verdict"] in ("partial_modified", "partial_reuse")
    by = {row["file"]: row["class"] for row in r["per_file"]}
    assert by["identical.c"] == "identical_copy"                    # 등일 복제
    assert by["parser.c"] == "partial_modified"                     # 복사 후 수정
    assert by["net.c"] == "partial_reuse"                           # 원본 일부 복사
    assert by["crypto.c"] == "restructured"                         # 재배열+구조 변경
    assert r["total_paired_lines"] > 0 and r["files"]["paired"] == 4
    assert r["note"].startswith("복제 구조를 측정한다")              # 법적 판정 아님 명시


def test_verdict_is_the_line_weighted_majority(tmp_path):
    root = str(tmp_path / "tree")
    _make(root)
    r = classify(os.path.join(root, "vendored"), os.path.join(root, "upstream"))
    total = sum(r["class_lines"].values())
    assert total == r["total_paired_lines"]
    verdict_lines = r["class_lines"][r["verdict"]]
    assert verdict_lines == max(r["class_lines"].values())          # 다수결 = 최대 라인 가중


def test_missing_trees_are_reported_not_guessed(tmp_path):
    r = classify(str(tmp_path / "nope"), str(tmp_path / "also-nope"))
    assert r["status"] == "not_present" and "not found" in r["reason"]
    assert "not found" in r["reason"] and "지정한다" in r["reason"]   # 정직한 사유: 경로 지정이 처방


def test_render_and_report_files(tmp_path):
    root = str(tmp_path / "tree")
    _make(root)
    r = classify(os.path.join(root, "vendored"), os.path.join(root, "upstream"))
    md = write_report(r, str(tmp_path / "out"))
    assert os.path.exists(md[0]) and os.path.exists(md[1])
    text = open(md[0], encoding="utf-8").read()
    assert "mOSS" in text and "라인 가중 다수결" in text and "법적 판정" in text


def test_cli_moss_classify_end_to_end(tmp_path):
    """cli.main 경로(rc·json·파일 산출) — 조용한 rc=2 함정(규율 ⑪) 재검증."""
    root = str(tmp_path / "tree")
    _make(root)
    out = str(tmp_path / "out")
    import io as _io
    import contextlib
    buf = _io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = main(["moss-classify", "--vendored", os.path.join(root, "vendored"),
                   "--upstream", os.path.join(root, "upstream"), "--out", out, "--json"])
    assert rc == 0
    files = os.listdir(out)
    assert "moss_classify.md" in files and "moss_classify.json" in files
    text = open(os.path.join(out, "moss_classify.json"), encoding="utf-8").read()
    assert '"verdict"' in text
    # rc=2: 없는 트리도 에러 코드가 아닌 정직 not_present(0)로 답하는지
    buf2 = _io.StringIO()
    with contextlib.redirect_stdout(buf2):
        rc2 = main(["moss-classify", "--vendored", str(tmp_path / "nope"),
                    "--upstream", os.path.join(root, "upstream"), "--json"])
    assert rc2 == 0 and '"not_present"' in buf2.getvalue()
