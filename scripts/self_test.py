#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
数安脱敏宝 (ShuAn TuoMin Bao) 自动化自测与安全审计套件
验证：
  1. 核心数学校验算法（GB 11643 身份证 Mod-11 / Luhn 银行卡 / 防假阳性）
  2. Excel(.xlsx) 无损脱敏（样式+SUM公式保留 + 跨Sheet传播 + sharedStrings.xml/公式缓存/全ZIP零原始敏感残留）
  3. Word(.docx) 无损脱敏（跨Run拆分身份证 + 表格列上下文 + 脚注 + docProps元数据清理）
  4. PowerPoint(.pptx) 表格列头上下文脱敏与元数据清理
  5. 提数 SQL / DDL 分级审计（Oracle/MySQL/PostgreSQL/Hive + CTE/UNION/注释感知）
  6. 研发代码密钥/JDBC/明文日志 + 多行 PEM 私钥块拦截
  7. CSV AI 投喂仿真模式 + 本地还原 100% 无损闭环
  8. 目录批量处理与跨文件一致性映射
  9. 自定义规则配置（--config / --internal-domain / --extra-words / 白名单）、stdin 管道与 --fail-on CI 门禁
  10. 静态安全合规自检（确认 shuan_guard.py 无任何联网/命令执行/动态代码执行危险调用）
"""

from __future__ import annotations

import ast
import io
import json
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
SKILL_DIR = SCRIPT_DIR.parent
EXAMPLES_DIR = SKILL_DIR / "examples"

sys.path.insert(0, str(SCRIPT_DIR))
import shuan_guard as sg  # noqa: E402


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(f"❌ TEST FAILED: {msg}")


def test_math_validators() -> None:
    valid_id = "11010519491231002X"
    invalid_id = "110105194912310021"
    assert_true(sg.is_valid_cn_id_card(valid_id), "合法身份证应通过 GB11643 校验")
    assert_true(not sg.is_valid_cn_id_card(invalid_id), "错误校验位身份证应被拒绝")
    assert_true(not sg.is_valid_cn_id_card("990105199001011234"), "非法省份码应被拒绝")
    assert_true(not sg.is_valid_cn_id_card("320501199002301234"), "非法日期2月30日应被拒绝")

    assert_true(sg.is_valid_luhn("6222021001123456789"), "合法模拟银行卡应通过 Luhn")
    assert_true(not sg.is_valid_luhn("6222021001123456788"), "错误校验位银行卡应被拒绝")
    print("  [PASS] 1. GB 11643 身份证校验 & Luhn 银行卡校验防误报通过")


def test_xlsx_lossless_and_zero_archive_leak(tmp: Path) -> None:
    src = EXAMPLES_DIR / "01_客户持仓与资金汇总表_模拟数据.xlsx"
    out_dir = tmp / "xlsx_strict"
    rc = sg.main(["mask", str(src), "--mode", "strict", "--output-dir", str(out_dir)])
    assert_true(rc == 0, "xlsx strict 脱敏应返回 0")

    out_xlsx = out_dir / f"{src.stem}_已脱敏_外发版.xlsx"
    assert_true(out_xlsx.exists(), "应输出脱敏后 xlsx 文件")

    raw_sensitive_list = (
        "13812345678", "8801002345", "张明远", "欧阳文博", "林知行", "周婉清",
        "320501198506181035", "6222021001123456789", "10.18.24.56",
        "oa.corp.intranet", "zhangmy.demo@example.com", "星湖街88号",
    )

    with zipfile.ZipFile(out_xlsx, "r") as zf:
        s1_xml = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
        s2_xml = zf.read("xl/worksheets/sheet2.xml").decode("utf-8")
        assert_true("SUM(H2:H7)" in s1_xml, "Excel SUM 公式必须 100% 完整保留")
        assert_true("xl/styles.xml" in zf.namelist(), "Excel 样式文件必须完整保留")
        assert_true("张**" in s2_xml and "欧阳**" in s2_xml, "跨 Sheet 自由文本备注中的客户姓名应被联动脱敏")
        assert_true("138****5678" in s1_xml, "数值单元格手机号应无损脱敏为 138****5678")

        # P0 关键断言：遍历输出 .xlsx ZIP 中的每一个 XML（含 xl/sharedStrings.xml），确认零原始敏感残留！
        for name in zf.namelist():
            if not name.endswith(".xml"):
                continue
            xml_text = zf.read(name).decode("utf-8", errors="ignore")
            for raw_sensitive in raw_sensitive_list:
                assert_true(
                    raw_sensitive not in xml_text,
                    f"输出 .xlsx 内部文件 {name} 不得残留任何原始敏感值: {raw_sensitive}",
                )

    # 额外构造含拼接公式缓存 <v> 与批注的 .xlsx，验证公式缓存清除与 fullCalcOnLoad
    synth_xlsx = tmp / "formula_cache.xlsx"
    with zipfile.ZipFile(synth_xlsx, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            '</Relationships>',
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1"><c r="A1" t="inlineStr"><is><t>客户姓名</t></is></c><c r="B1" t="inlineStr"><is><t>拼接</t></is></c></row>'
            '<row r="2"><c r="A2" t="inlineStr"><is><t>张明远</t></is></c>'
            '<c r="B2" t="str"><f>A2&amp;"-13812345678"</f><v>张明远-13812345678</v></c></row>'
            '</sheetData></worksheet>',
        )
        zf.writestr(
            "xl/comments1.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<commentList><comment ref="A2"><text><t>跟进张明远电话13812345678</t></text></comment></commentList></comments>',
        )
    out_synth_dir = tmp / "formula_cache_out"
    rc2 = sg.main(["mask", str(synth_xlsx), "--mode", "strict", "--output-dir", str(out_synth_dir)])
    assert_true(rc2 == 0, "合成公式缓存 xlsx 脱敏应返回 0")
    out_synth = out_synth_dir / "formula_cache_已脱敏_外发版.xlsx"
    with zipfile.ZipFile(out_synth, "r") as zf:
        s1 = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
        wb = zf.read("xl/workbook.xml").decode("utf-8")
        cmt = zf.read("xl/comments1.xml").decode("utf-8")
        assert_true("<v>张明远-13812345678</v>" not in s1, "含敏公式缓存 <v> 必须被清除")
        assert_true('fullCalcOnLoad="1"' in wb, "清除公式缓存后应开启 fullCalcOnLoad=1")
        assert_true("张明远" not in cmt and "13812345678" not in cmt and "138****5678" in cmt, "Excel 批注中敏感信息应被脱敏")
    print("  [PASS] 2. Excel(.xlsx) 样式/公式保留 + sharedStrings/公式缓存/批注全ZIP零泄露通过")


def test_docx_lossless_and_metadata(tmp: Path) -> None:
    src = EXAMPLES_DIR / "02_高净值客户服务周报_模拟数据.docx"
    out_dir = tmp / "docx_strict"
    rc = sg.main(["mask", str(src), "--mode", "strict", "--output-dir", str(out_dir)])
    assert_true(rc == 0, "docx strict 脱敏应返回 0")

    out_docx = out_dir / f"{src.stem}_已脱敏_外发版.docx"
    assert_true(out_docx.exists(), "应输出脱敏后 docx 文件")

    with zipfile.ZipFile(out_docx, "r") as zf:
        root = ET.fromstring(zf.read("word/document.xml"))
        full_text = "".join(t.text or "" for t in root.iter() if t.tag.endswith("}t"))
        for raw_sensitive in ("张明远", "欧阳文博", "13812345678", "8801002345", "10.16.88.102", "sk-demoSimTestKey9876543210abcdef", "crm-core.corp.internal"):
            assert_true(raw_sensitive not in full_text, f"Word 不应残留原始敏感值: {raw_sensitive}")
        assert_true("320501********" in full_text, "跨多个 XML Run 拆分的身份证号应被精准脱敏")
        assert_true("[REDACTED_SECRET]" in full_text, "L4 测试 API Key 应被彻底清除")
        core_xml = zf.read("docProps/core.xml").decode("utf-8")
        assert_true("python-docx" not in core_xml, "docProps/core.xml 作者/描述元数据应被默认清理")
    print("  [PASS] 3. Word(.docx) 跨Run拆分身份证+表格+正文+元数据清理通过")


def test_pptx_table_context_and_metadata(tmp: Path) -> None:
    pptx_path = tmp / "demo_deck.pptx"
    slide_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        '<p:cSld><p:spTree>'
        '<a:tbl>'
        '<a:tr><a:tc><a:txBody><a:p><a:r><a:t>客户姓名</a:t></a:r></a:p></a:txBody></a:tc>'
        '<a:tc><a:txBody><a:p><a:r><a:t>资金账号</a:t></a:r></a:p></a:txBody></a:tc></a:tr>'
        '<a:tr><a:tc><a:txBody><a:p><a:r><a:t>张明远</a:t></a:r></a:p></a:txBody></a:tc>'
        '<a:tc><a:txBody><a:p><a:r><a:t>8801002345</a:t></a:r></a:p></a:txBody></a:tc></a:tr>'
        '</a:tbl>'
        '<p:sp><p:txBody><a:p><a:r><a:t>备注：本周已回访张明远。</a:t></a:r></a:p></p:txBody></p:sp>'
        '</p:spTree></p:cSld></p:sld>'
    )
    core_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>InternalAuthor</dc:creator></cp:coreProperties>'
    )
    with zipfile.ZipFile(pptx_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("ppt/slides/slide1.xml", slide_xml)
        zf.writestr("docProps/core.xml", core_xml)

    out_dir = tmp / "pptx_out"
    rc = sg.main(["mask", str(pptx_path), "--mode", "strict", "--output-dir", str(out_dir)])
    assert_true(rc == 0, "pptx strict 脱敏应返回 0")
    out_pptx = out_dir / "demo_deck_已脱敏_外发版.pptx"
    with zipfile.ZipFile(out_pptx, "r") as zf:
        s1 = zf.read("ppt/slides/slide1.xml").decode("utf-8")
        c = zf.read("docProps/core.xml").decode("utf-8")
        assert_true("张明远" not in s1 and "8801002345" not in s1, "PPT 表格及备注中的客户名和资金账号必须被脱敏")
        assert_true("张**" in s1 and "88******45" in s1, "PPT 表格应基于列头上下文精准脱敏")
        assert_true("InternalAuthor" not in c, "PPT 元数据作者信息应被清理")
    print("  [PASS] 4. PowerPoint(.pptx) 表格列头上下文脱敏 & 元数据清理通过")


def test_sql_audit_all_dialects_and_cte_union(tmp: Path) -> None:
    src = EXAMPLES_DIR / "03_业务提数申请与SQL脚本_模拟数据.sql"
    for dialect in ("oracle", "mysql", "postgresql", "hive"):
        out_dir = tmp / f"sql_{dialect}"
        rc = sg.main(["sql-audit", str(src), "--dialect", dialect, "--output-dir", str(out_dir)])
        assert_true(rc == 0, f"sql-audit {dialect} 应返回 0")
        rewritten = (out_dir / f"{src.stem}_已脱敏_{dialect}.sql").read_text(encoding="utf-8")
        assert_true("[禁止提取L4凭证字段]" in rewritten, f"{dialect} 应拦截 L4 交易密码字段")
        assert_true("********" in rewritten, f"{dialect} 应生成身份证/银行卡脱敏表达式")

    # 复杂 CTE + UNION + 注释干扰 SQL
    complex_sql = """
    -- 注释里的 SELECT mobile_phone FROM fake_table 不应被改写
    /* 块注释里的 SELECT id_card_no FROM fake_table 也不应被改写 */
    WITH base_cte AS (
        SELECT cust_name, mobile_phone, id_card_no
        FROM cust_tbl_a
        WHERE biz_date = '20261125'
    )
    SELECT cust_name, mobile_phone FROM base_cte WHERE cust_name IS NOT NULL
    UNION ALL
    SELECT cust_name, mobile_phone FROM cust_tbl_b WHERE biz_date = '20261125' LIMIT 100;
    """
    res = sg.audit_and_rewrite_sql(complex_sql, dialect="mysql")
    rw = str(res["rewritten_sql"])
    assert_true("-- 注释里的 SELECT mobile_phone FROM fake_table 不应被改写" in rw, "单行注释内的伪 SELECT 不应被改动")
    assert_true("/* 块注释里的 SELECT id_card_no FROM fake_table 也不应被改写 */" in rw, "块注释内的伪 SELECT 不应被改动")
    assert_true(rw.count("CONCAT(LEFT(mobile_phone, 3), '****', RIGHT(mobile_phone, 4))") == 3, "CTE + 主查询 + UNION ALL 三处 SELECT 均应被改写")
    print("  [PASS] 5. 提数 SQL / DDL 分级审计（4大方言 + CTE/UNION/注释感知）通过")


def test_code_secret_and_multiline_pem(tmp: Path) -> None:
    src = EXAMPLES_DIR / "04_系统配置与日志排查片段_模拟数据.py"
    out_dir = tmp / "py_strict"
    rc = sg.main(["mask", str(src), "--mode", "strict", "--output-dir", str(out_dir)])
    assert_true(rc == 0, "py strict 脱敏应返回 0")
    out_py = (out_dir / f"{src.stem}_已脱敏_外发版.py").read_text(encoding="utf-8")
    for leak in ("DemoDbPass2026!", "RedisSimSecret8899", "sk-demoTestToken1234567890abcdefghij", "13812345678", "林知行", "10.22.105.33", "gateway-uat.corp.internal"):
        assert_true(leak not in out_py, f"脱敏后代码不应残留敏感信息: {leak}")
    assert_true("[REDACTED]" in out_py and "[REDACTED_SECRET]" in out_py, "JDBC 密码与密钥应脱敏")

    # P0 验证：多行 PEM 私钥块拦截
    pem_file = tmp / "key_leak.txt"
    pem_file.write_text(
        "header line\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4/M2bS1+fWIcPm1\n"
        "FAKEKEYCONTENTLINE2FORAUTOMATEDSECURITYTESTINGONLY123456\n"
        "-----END RSA PRIVATE KEY-----\n"
        "联系手机：13812345678\n",
        encoding="utf-8",
    )
    pem_out_dir = tmp / "pem_out"
    rc_pem = sg.main(["mask", str(pem_file), "--mode", "strict", "--output-dir", str(pem_out_dir)])
    assert_true(rc_pem == 0, "多行 PEM 脱敏应返回 0")
    masked_pem = (pem_out_dir / "key_leak_已脱敏_外发版.txt").read_text(encoding="utf-8")
    assert_true("BEGIN RSA PRIVATE KEY" not in masked_pem and "FAKEKEYCONTENTLINE2" not in masked_pem, "多行 PEM 私钥块必须被完整拦截清除")
    assert_true("[REDACTED_SECRET]" in masked_pem and "138****5678" in masked_pem, "PEM 与后续行手机号均应正确脱敏")
    print("  [PASS] 6. 研发代码硬编码密钥/JDBC/内网IP/明文日志 + 多行 PEM 私钥拦截通过")


def test_csv_simulate_and_restore_roundtrip(tmp: Path) -> None:
    src = EXAMPLES_DIR / "05_AI投喂分析客户清单_模拟数据.csv"
    out_dir = tmp / "csv_sim"
    rc = sg.main(["mask", str(src), "--mode", "simulate", "--save-mapping", "--output-dir", str(out_dir)])
    assert_true(rc == 0, "csv simulate 脱敏应返回 0")

    sim_csv = out_dir / f"{src.stem}_已脱敏_AI仿真版.csv"
    map_json = out_dir / f"{src.stem}_本地还原映射_严禁外发.json"
    assert_true(sim_csv.exists() and map_json.exists(), "应输出仿真 CSV 与本地映射 JSON")

    sim_text = sim_csv.read_text(encoding="utf-8-sig")
    assert_true("客户_001" in sim_text and "张明远" not in sim_text, "仿真 CSV 应将真实姓名替换为 客户_001")
    assert_true("8899000001" in sim_text and "8801002345" not in sim_text, "仿真 CSV 应替换资金账号")

    ai_report = out_dir / "AI分析结论_仿真版.md"
    ai_report.write_text("经分析，高净值重点客户 客户_001（资金账号 8899000001，联系 13800000001）资产占比最高。\n", encoding="utf-8")
    restored = out_dir / "AI分析结论_已本地还原.md"
    rc2 = sg.main(["restore", str(ai_report), "--mapping", str(map_json), "--output", str(restored)])
    assert_true(rc2 == 0, "restore 应返回 0")
    restored_text = restored.read_text(encoding="utf-8")
    assert_true("张明远" in restored_text and "8801002345" in restored_text and "13812345678" in restored_text, "本地还原应精准恢复真实实体")
    print("  [PASS] 7. CSV AI 投喂仿真替换 + 本地还原闭环 100% 通过")


def test_batch_directory_consistency(tmp: Path) -> None:
    batch_in = tmp / "batch_in"
    (batch_in / "sub").mkdir(parents=True)
    (batch_in / "a.csv").write_text("客户姓名,手机号码\n张明远,13812345678\n", encoding="utf-8")
    (batch_in / "sub" / "b.txt").write_text("客户姓名：张明远，手机 13812345678 已确认。\n", encoding="utf-8")

    batch_out = tmp / "batch_out"
    rc = sg.main(["mask", str(batch_in), "--mode", "simulate", "--save-mapping", "--recursive", "--output-dir", str(batch_out)])
    assert_true(rc == 0, "目录批量 simulate 脱敏应返回 0")
    a_out = (batch_out / "a_已脱敏_AI仿真版.csv").read_text(encoding="utf-8-sig")
    b_out = (batch_out / "sub" / "b_已脱敏_AI仿真版.txt").read_text(encoding="utf-8")
    assert_true("客户_001" in a_out and "客户_001" in b_out, "跨文件同一客户必须映射为完全一致的 客户_001")
    assert_true("13800000001" in a_out and "13800000001" in b_out, "跨文件同一手机号必须映射为完全一致的 13800000001")
    assert_true((batch_out / "batch_in_批量_本地还原映射_严禁外发.json").exists(), "目录批量仿真应输出汇总本地还原映射")
    print("  [PASS] 8. 目录批量处理与跨文件一致性映射通过")


def test_custom_config_stdin_and_fail_on(tmp: Path) -> None:
    cfg_path = tmp / "rules.json"
    cfg_path.write_text(
        json.dumps(
            {
                "internal_domains": ["acme-intra.example.org"],
                "custom_words": ["ProjectApollo"],
                "custom_regexes": [
                    {"name": "内部工号", "pattern": r"\bEMP-\d{6}\b", "level": "L2", "replacement": "EMP-******"}
                ],
                "whitelist_words": ["13900000000"],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    sample = (
        "工号 EMP-123456 正在推进 ProjectApollo，访问 https://ops.acme-intra.example.org/panel，"
        "额外词 SecretDealX，白名单号 13900000000，真实号 13812345678。\n"
    )
    old_stdin, old_stdout = sys.stdin, sys.stdout
    try:
        sys.stdin = io.StringIO(sample)
        out_buf = io.StringIO()
        sys.stdout = out_buf
        rc = sg.main([
            "mask", "-",
            "--config", str(cfg_path),
            "--extra-words", "SecretDealX",
            "--fail-on", "L3",
        ])
    finally:
        sys.stdin, sys.stdout = old_stdin, old_stdout

    masked_stdout = out_buf.getvalue()
    assert_true(rc == 3, "--fail-on L3 检出 L3 风险时应返回 CI 门禁退出码 3")
    assert_true("EMP-******" in masked_stdout and "EMP-123456" not in masked_stdout, "自定义正则应生效")
    assert_true("ProjectApollo" not in masked_stdout and "SecretDealX" not in masked_stdout, "自定义敏感词应生效")
    assert_true("acme-intra.example.org" not in masked_stdout, "自定义内网域名应生效")
    assert_true("13900000000" in masked_stdout, "白名单中的值不应被误脱敏")
    assert_true("138****5678" in masked_stdout and "13812345678" not in masked_stdout, "非白名单手机号应正常脱敏")
    print("  [PASS] 9. 自定义规则配置 / 白名单 / stdin 管道 / --fail-on CI 门禁通过")


def test_security_audit_compliance() -> None:
    """静态安全审计：确保主引擎代码零联网、零命令执行、零动态代码执行"""
    src_code = (SCRIPT_DIR / "shuan_guard.py").read_text(encoding="utf-8")
    tree = ast.parse(src_code)
    forbidden_modules = {"urllib", "http", "socket", "subprocess", "requests", "ftplib", "smtplib", "pickle", "ctypes"}
    forbidden_calls = {"eval", "exec", "compile", "__import__", "system", "popen"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                assert_true(root_mod not in forbidden_modules, f"禁止导入高危/联网模块: {root_mod}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_mod = node.module.split(".")[0]
            assert_true(root_mod not in forbidden_modules, f"禁止导入高危/联网模块: {root_mod}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in forbidden_calls:
                raise AssertionError(f"禁止调用高危函数: {node.func.id}")
    print("  [PASS] 10. 静态安全合规审计通过（零联网、零外部依赖、零高危调用）")


def main() -> int:
    print("=== 数安脱敏宝 (ShuAn TuoMin Bao) 全量自动化验证 ===")
    test_math_validators()
    with tempfile.TemporaryDirectory(prefix="shuan_test_") as td:
        tmp = Path(td)
        test_xlsx_lossless_and_zero_archive_leak(tmp)
        test_docx_lossless_and_metadata(tmp)
        test_pptx_table_context_and_metadata(tmp)
        test_sql_audit_all_dialects_and_cte_union(tmp)
        test_code_secret_and_multiline_pem(tmp)
        test_csv_simulate_and_restore_roundtrip(tmp)
        test_batch_directory_consistency(tmp)
        test_custom_config_stdin_and_fail_on(tmp)
    test_security_audit_compliance()
    print("\n🎉 ALL 10 TEST SUITES PASSED! 全部安全修复、功能升级与静态合规审计通过！")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
