#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
数安脱敏宝 (ShuAn TuoMin Bao) —— 确定性敏感数据检测、无损脱敏与提数 SQL 审计引擎
================================================================================
特点：
  1. 100% 纯 Python 3 标准库实现（零第三方依赖、零外部网络访问、安全审计友好）
  2. 支持无损处理 Excel(.xlsx) / Word(.docx) / PPT(.pptx) / CSV / TSV / TXT / MD /
     JSON / YAML / SQL / Python / Java / JS / 日志与配置文件
  3. 确定性校验算法防误报（GB 11643 身份证 Mod-11、银行卡 Luhn 校验、列头+KV上下文感知、
     跨段落/跨Sheet实体传播）
  4. 支持四大能力：
     - scan      : 仅安检扫描，输出《数据安全风险核验清单》
     - mask      : 格式无损脱敏（strict 外发严控模式 / simulate AI投喂仿真模式）
     - restore   : 使用本地映射文件还原 AI 仿真输出（仅限本地）
     - sql-audit : 证券提数 SQL / DDL 分级审计与多方言脱敏 SQL 一键生成
"""

from __future__ import annotations

import argparse
import csv
import datetime
import hashlib
import io
import json
import os
import re
import sys
import time
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

# ============================================================================
# 1. 合规分级元数据与正则定义（对齐 JR/T 0158-2018 & JR/T 0197-2020）
# ============================================================================

LEVEL_ORDER = {"L4": 4, "L3": 3, "L2": 2, "L1": 1}

CATEGORY_META: Dict[str, Dict[str, str]] = {
    "JDBC_CREDENTIAL": {
        "name": "数据库连接凭证",
        "level": "L4",
        "basis": "《证券期货业网络和信息安全管理办法》系统认证与访问控制要求",
        "advice": "严禁外发或硬编码，必须清除密码并使用配置中心/密钥管理服务",
    },
    "PASSWORD_SECRET": {
        "name": "密钥/口令/Token凭证",
        "level": "L4",
        "basis": "JR/T 0197-2020 第4级（用户鉴别信息与系统核心密钥）",
        "advice": "强制清除或全遮蔽，切勿传入代码仓库、文档或外部对话",
    },
    "BANK_CARD": {
        "name": "银行卡号/三方存管账号",
        "level": "L4",
        "basis": "JR/T 0158-2018 客户银行账户信息（高危金融支付敏感项）",
        "advice": "外发须保留前6后4掩码或移除，AI分析建议仿真替换",
    },
    "ID_CARD_CN": {
        "name": "居民身份证号",
        "level": "L3",
        "basis": "JR/T 0158-2018 3级敏感信息 / 《个人信息保护法》敏感个人信息",
        "advice": "外发须保留前6后4掩码，遵循最小必要原则",
    },
    "FUND_ACCOUNT": {
        "name": "证券资金账号/客户号",
        "level": "L3",
        "basis": "JR/T 0158-2018 客户账户类3级敏感数据",
        "advice": "保留前2后2掩码，或使用仿真账号保持关联统计能力",
    },
    "SHAREHOLDER_CODE": {
        "name": "证券股东代码/证券账户",
        "level": "L3",
        "basis": "JR/T 0158-2018 证券账户标识类3级敏感数据",
        "advice": "保留前2后2掩码或仿真替换",
    },
    "PHONE_CN": {
        "name": "手机号码",
        "level": "L3",
        "basis": "JR/T 0158-2018 个人联系信息 / 《个人信息保护法》",
        "advice": "外发须保留前3后4掩码（如 138****5678）",
    },
    "CUSTOMER_NAME": {
        "name": "客户姓名/个人姓名",
        "level": "L3",
        "basis": "JR/T 0158-2018 个人身份基础信息",
        "advice": "外发保留姓氏掩码（如 张**），AI分析建议替换为 客户_001",
    },
    "HOME_ADDRESS": {
        "name": "详细住址/联系地址",
        "level": "L3",
        "basis": "JR/T 0158-2018 个人行踪与居住地址信息",
        "advice": "仅保留省市级行政区，遮蔽街道门牌号",
    },
    "FINANCIAL_AMOUNT": {
        "name": "客户敏感资产/持仓金额",
        "level": "L3",
        "basis": "JR/T 0158-2018 客户资产与交易明细类3级敏感数据",
        "advice": "外发需评估最小必要，建议汇总统计或开启 --mask-amounts 区间化/脱敏",
    },
    "EMAIL": {
        "name": "电子邮箱",
        "level": "L2",
        "basis": "JR/T 0158-2018 内部及个人一般联系信息",
        "advice": "按受众最小必要进行用户名掩码",
    },
    "INTERNAL_IP": {
        "name": "内网IP地址/服务端口",
        "level": "L2",
        "basis": "JR/T 0158-2018 信息系统拓扑与网络配置信息",
        "advice": "对外材料与日志排查外发前应遮蔽内网主机段",
    },
    "INTERNAL_URL": {
        "name": "内部系统域名/地址",
        "level": "L2",
        "basis": "内部信息系统基础设施安全基线",
        "advice": "对外共享前建议替换为占位域名",
    },
    "USCC": {
        "name": "统一社会信用代码",
        "level": "L2",
        "basis": "机构主体识别信息（结合客户关系场景按内部敏感管理）",
        "advice": "视外发对象决定是否遮蔽中间主体码",
    },
    "CUSTOM_SENSITIVE": {
        "name": "自定义敏感词/规则命中",
        "level": "L3",
        "basis": "用户自定义安全规则配置（--config / --extra-words）",
        "advice": "按自定义安全策略进行脱敏或替换",
    },
}

VALID_PROVINCE_CODES: Set[str] = {
    "11", "12", "13", "14", "15", "21", "22", "23",
    "31", "32", "33", "34", "35", "36", "37",
    "41", "42", "43", "44", "45", "46",
    "50", "51", "52", "53", "54",
    "61", "62", "63", "64", "65",
    "71", "81", "82", "91",
}

COMPOUND_SURNAMES: Set[str] = {
    "欧阳", "太史", "端木", "上官", "司马", "东方", "独孤", "南宫", "万俟",
    "闻人", "夏侯", "诸葛", "尉迟", "公羊", "赫连", "澹台", "皇甫", "宗政",
    "濮阳", "公冶", "太叔", "申屠", "公孙", "慕容", "仲孙", "钟离", "长孙",
    "宇文", "司徒", "鲜于", "司空", "闾丘", "子车", "亓官", "司寇", "巫马",
    "公西", "颛孙", "壤驷", "公良", "漆雕", "乐正", "宰父", "谷梁", "拓跋",
    "夹谷", "轩辕", "令狐", "段干", "百里", "呼延", "东郭", "南门", "羊舌",
    "微生", "公户", "公玉", "公仪", "梁丘", "公仲", "公上", "公门", "公山",
    "公坚", "左丘", "公伯", "西门", "公祖", "第五", "公乘", "贯丘", "公皙",
    "南荣", "东里", "东宫", "仲长", "子书", "子桑", "即墨", "达奚", "褚师",
}

# 列头语义映射（用于 Excel / CSV / Word表格 / PPT表格 上下文感知）
HEADER_CATEGORY_KEYWORDS: List[Tuple[str, Tuple[str, ...]]] = [
    ("PASSWORD_SECRET", ("密码", "口令", "密钥", "secret", "password", "passwd", "token", "api_key", "apikey")),
    ("BANK_CARD", ("银行卡", "银行账号", "三方存管", "存管账号", "借记卡", "bank_card", "bank_acct", "card_no")),
    ("ID_CARD_CN", ("身份证", "证件号", "证件号码", "身份号", "id_card", "id_no", "cert_no", "zjbh")),
    ("FUND_ACCOUNT", ("资金账号", "资金账户", "客户号", "客户代码", "客户编号", "fund_acct", "fund_account", "client_id", "cust_id", "cust_no", "zjzh", "khh")),
    ("SHAREHOLDER_CODE", ("股东代码", "股东账号", "证券账号", "证券账户", "股东卡", "secu_acct", "stock_acct", "holder_code", "gddm", "gdzh")),
    ("PHONE_CN", ("手机", "手机号", "手机号码", "联系电话", "移动电话", "电话号码", "mobile", "phone", "cellphone", "sjhm", "lxdh")),
    ("CUSTOMER_NAME", ("客户姓名", "投资者姓名", "投资者名称", "开户人", "持有人", "客户名称", "姓名", "联系人", "经办人姓名", "cust_name", "client_name", "real_name", "khxm")),
    ("HOME_ADDRESS", ("家庭住址", "联系地址", "居住地址", "身份证地址", "证件地址", "常住地址", "住址", "通讯地址", "address", "home_addr", "cust_addr", "lxdz")),
    ("EMAIL", ("邮箱", "电子邮件", "电子邮箱", "email", "e_mail", "mail")),
    ("FINANCIAL_AMOUNT", ("总资产", "持仓市值", "可用资金", "账户余额", "净资产", "交易金额", "申购金额", "赎回金额", "持仓金额", "浮动盈亏", "total_asset", "market_val", "balance", "avail_amt", "position_val")),
]

# KV 文本标签正则（用于自由文本、Word段落、JSON/Python字典、代码日志、配置文件）
KV_PATTERNS: List[Tuple[str, re.Pattern]] = [
    (
        "CUSTOMER_NAME",
        re.compile(
            r"(?P<prefix>(?:客户姓名|投资者姓名|开户人|持有人|联系人|姓名|cust_name|client_name)['\"]?\s*[:：=]\s*['\"]?)"
            r"(?P<val>[\u4e00-\u9fa5]{2,4})"
            r"(?=['\"\s,，;；。\)\）\n]|$)"
        ),
    ),
    (
        "FUND_ACCOUNT",
        re.compile(
            r"(?P<prefix>(?:资金账号|资金账户|客户号|客户代码|fund_acct|fund_account|client_id|cust_id|zjzh)['\"]?\s*[:：=]\s*['\"]?)"
            r"(?P<val>[A-Za-z0-9]{6,14})"
            r"(?=['\"\s,，;；。\)\）\n]|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "SHAREHOLDER_CODE",
        re.compile(
            r"(?P<prefix>(?:股东代码|股东账号|证券账号|证券账户|secu_acct|holder_code|gddm)['\"]?\s*[:：=]\s*['\"]?)"
            r"(?P<val>[A-Za-z0-9]{8,12})"
            r"(?=['\"\s,，;；。\)\）\n]|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "HOME_ADDRESS",
        re.compile(
            r"(?P<prefix>(?:家庭住址|联系地址|居住地址|身份证地址|通讯地址|地址)['\"]?\s*[:：=]\s*['\"]?)"
            r"(?P<val>[\u4e00-\u9fa5A-Za-z0-9#\-号楼室单元层弄巷路街区市省县村]{8,60})"
            r"(?=['\"\s,，;；。\)\）\n]|$)"
        ),
    ),
]

# 通用无上下文依赖的高精度正则
RE_JDBC = re.compile(
    r"(?:jdbc:[a-z0-9_+:-]+://|(?:mysql|postgresql|postgres|redis|mongodb|amqp|oracle)://)"
    r"[^\s'\"<>]*?(?::[^@\s'\"<>]+@|password=[^&\s'\"<>]+)[^\s'\"<>]*",
    re.IGNORECASE,
)

RE_SECRET_KV = re.compile(
    r"(?P<prefix>\b(?:password|passwd|pwd|secret|secret_key|app_secret|api_key|apikey|access_key|access_token|"
    r"private_key|auth_token|client_secret|db_pass|db_password|redis_password|jwt_secret|encrypt_key|"
    r"trade_pwd|密码|口令|密钥)\b['\"]?\s*[:：=]\s*['\"]?)"
    r"(?P<val>[^\s'\",;，；\}\)\]]{4,128})"
    r"(?=['\"\s,;，；\}\)\]]|$)",
    re.IGNORECASE,
)

RE_TOKEN_PREFIX = re.compile(
    r"(?<![A-Za-z0-9_])(?:sk-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|LTAI[A-Za-z0-9]{12,}|"
    r"Bearer\s+[A-Za-z0-9\-._~+/]+=*|eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"
)

RE_PEM_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{16,}?-----END [A-Z ]*PRIVATE KEY-----"
)

RE_ID_CARD = re.compile(r"(?<![0-9A-Za-z])([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?![0-9A-Za-z])")
RE_BANK_CARD = re.compile(r"(?<![0-9])((?:62|4\d|5[1-5]|35|37|6011|65)\d{14,17})(?![0-9])")
RE_PHONE_CN = re.compile(r"(?<![0-9])(1[3-9]\d{9})(?![0-9])")
RE_SH_SHAREHOLDER = re.compile(r"(?<![A-Za-z0-9])([ABDF]\d{9})(?![A-Za-z0-9])")
RE_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,12})(?![A-Za-z0-9._%+-])")
RE_INTERNAL_IP = re.compile(
    r"(?<![0-9.])((?:10\.(?:\d{1,3}\.){2}\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3})(?::\d{2,5})?)(?![0-9.])"
)
RE_INTERNAL_URL = re.compile(
    r"https?://(?:[a-zA-Z0-9-]+\.)*(?:internal|corp|local|intranet|lan|private)(?::\d{2,5})?(?:/[^\s'\"<>，。；）\)]*)?",
    re.IGNORECASE,
)
RE_USCC = re.compile(r"(?<![0-9A-Z])([159Y][1239][0-9]{6}[0-9A-HJ-NPQRTUWXY]{10})(?![0-9A-Z])")


# ============================================================================
# 2. 数学校验算法（确保高精度、极低误报）
# ============================================================================

def is_valid_cn_id_card(id_str: str) -> bool:
    """严格校验 18 位中国居民身份证号（省份码 + 合法日期 + GB 11643-1999 Mod-11 校验位）"""
    if len(id_str) != 18:
        return False
    if id_str[:2] not in VALID_PROVINCE_CODES:
        return False
    try:
        year = int(id_str[6:10])
        month = int(id_str[10:12])
        day = int(id_str[12:14])
        if not (1900 <= year <= 2030):
            return False
        datetime.date(year, month, day)
    except ValueError:
        return False
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    check_map = "10X98765432"
    try:
        total = sum(int(id_str[i]) * weights[i] for i in range(17))
    except ValueError:
        return False
    return check_map[total % 11] == id_str[17].upper()


def is_valid_luhn(digits: str) -> bool:
    """银行卡号 Luhn Mod-10 校验算法"""
    if not digits.isdigit() or not (16 <= len(digits) <= 19):
        return False
    # 排除全同数字或简单递增序列
    if len(set(digits)) <= 2:
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def is_valid_ipv4_with_port(ip_port: str) -> bool:
    """校验 IPv4 各段在 0..255"""
    host = ip_port.split(":")[0]
    parts = host.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def is_likely_cn_name(text: str) -> bool:
    """判断单元格/值是否为合理的中文人名（排除表头词、合计词、常见机构词）"""
    s = text.strip()
    if not re.fullmatch(r"[\u4e00-\u9fa5]{2,4}", s):
        return False
    stop_words = {
        "合计", "总计", "小计", "汇总", "平均", "暂无", "未知", "空值", "无",
        "个人", "机构", "普通", "高净值", "零售", "专业", "合格", "正常", "冻结",
        "已销户", "未开通", "已开通", "备注", "说明", "状态", "类型", "客户", "姓名",
        "客户姓名", "投资者", "营业部", "分公司", "总部", "人民币", "美元",
        "港币", "股票", "基金", "债券", "现金", "买入", "卖出", "申购", "赎回",
    }
    if s in stop_words:
        return False
    if any(w in s for w in ("公司", "银行", "证券", "营业部", "中心", "部门", "合计", "总计", "汇总")):
        return False
    return True


def is_placeholder_secret(val: str) -> bool:
    """排除已经是占位符/脱敏值/环境变量引用的假阳性密钥"""
    low = val.lower().strip()
    if low in {"none", "null", "true", "false", "empty", "placeholder", "your_password", "changeme", "xxx", "****"}:
        return True
    if low.startswith(("${", "{{", "<", "[redacted", "[已脱敏", "os.environ", "os.getenv")):
        return True
    if set(low) <= {"*", "#", "x"}:
        return True
    return False


def match_header_category(header: Optional[str]) -> Optional[str]:
    """根据列头名称推断敏感类别（过滤长句子/含句号或长数字的数据行，避免误判表头）"""
    if not header:
        return None
    h = header.strip().lower()
    if not h or len(h) > 20:
        return None
    if any(p in h for p in ("。", "，", "；", "！", "？", "\n")) or re.search(r"\d{6,}", h):
        return None
    for cat, keywords in HEADER_CATEGORY_KEYWORDS:
        for kw in keywords:
            if kw in h:
                return cat
    return None


# ============================================================================
# 3. 数据结构与脱敏转换引擎
# ============================================================================

@dataclass
class CustomRegexRule:
    name: str
    pattern: re.Pattern
    level: str = "L3"
    replacement: str = "[REDACTED_CUSTOM]"


@dataclass
class RuleConfig:
    """用户自定义检测与脱敏规则配置（支持 --config / --internal-domain / --extra-words）"""
    internal_domains: List[str] = field(default_factory=list)
    custom_words: List[str] = field(default_factory=list)
    custom_regexes: List[CustomRegexRule] = field(default_factory=list)
    whitelist_words: Set[str] = field(default_factory=set)
    scrub_metadata: bool = True
    _internal_domain_regex: Optional[re.Pattern] = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        cleaned_domains = [d.strip().lower().lstrip(".") for d in self.internal_domains if d and d.strip()]
        self.internal_domains = list(dict.fromkeys(cleaned_domains))
        self.custom_words = [w.strip() for w in self.custom_words if w and w.strip()]
        self.whitelist_words = {w.strip() for w in self.whitelist_words if w and w.strip()}
        if self.internal_domains:
            dom_alt = "|".join(re.escape(d) for d in self.internal_domains)
            self._internal_domain_regex = re.compile(
                rf"https?://(?:[a-zA-Z0-9-]+\.)*(?:{dom_alt})(?::\d{{2,5}})?(?:/[^\s'\"<>，。；）\)]*)?",
                re.IGNORECASE,
            )

    @classmethod
    def from_args(
        cls,
        config_path: Optional[str] = None,
        internal_domains: Optional[Sequence[str]] = None,
        extra_words: Optional[Sequence[str]] = None,
        scrub_metadata: bool = True,
    ) -> "RuleConfig":
        domains: List[str] = []
        words: List[str] = []
        regexes: List[CustomRegexRule] = []
        whitelist: Set[str] = set()

        if config_path:
            raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
            domains.extend(raw.get("internal_domains", []))
            words.extend(raw.get("custom_words", []))
            whitelist.update(raw.get("whitelist_words", []))
            for item in raw.get("custom_regexes", []):
                pat_str = item.get("pattern", "")
                if not pat_str:
                    continue
                lvl = str(item.get("level", "L3")).upper()
                if lvl not in LEVEL_ORDER:
                    lvl = "L3"
                regexes.append(
                    CustomRegexRule(
                        name=str(item.get("name", "自定义正则")),
                        pattern=re.compile(pat_str),
                        level=lvl,
                        replacement=str(item.get("replacement", "[REDACTED_CUSTOM]")),
                    )
                )

        if internal_domains:
            for entry in internal_domains:
                domains.extend(part.strip() for part in entry.split(",") if part.strip())
        if extra_words:
            for entry in extra_words:
                words.extend(part.strip() for part in entry.split(",") if part.strip())

        return cls(
            internal_domains=domains,
            custom_words=words,
            custom_regexes=regexes,
            whitelist_words=whitelist,
            scrub_metadata=scrub_metadata,
        )


@dataclass
class SpanMatch:
    start: int
    end: int
    category: str
    value: str
    method: str  # 例如 "GB11643校验", "Luhn校验", "列头语义", "KV标签", "实体传播"
    priority: int
    custom_level: Optional[str] = None
    custom_name: Optional[str] = None
    custom_replacement: Optional[str] = None


@dataclass
class Finding:
    location: str
    category: str
    category_name: str
    level: str
    method: str
    safe_preview: str
    masked_value: str
    basis: str


class MaskingEngine:
    """支持外发严控模式(strict)与一致性AI仿真模式(simulate)的脱敏核心"""

    def __init__(
        self,
        mode: str = "strict",
        mask_amounts: bool = False,
        rule_config: Optional[RuleConfig] = None,
    ):
        if mode not in ("strict", "simulate", "audit"):
            raise ValueError(f"Unsupported mode: {mode}")
        self.mode = mode
        self.mask_amounts = mask_amounts
        self.rule_config = rule_config or RuleConfig()
        self.sim_counters: Dict[str, int] = {}
        self.forward_map: Dict[Tuple[str, str], str] = {}
        self.reverse_map: Dict[str, str] = {}
        # 实体传播集合（第一遍结构化发现 -> 第二遍自由文本联动脱敏）
        self.propagated_entities: Dict[str, str] = {}  # value -> category

    @staticmethod
    def safe_preview(category: str, value: str) -> str:
        """生成可安全写入报告与控制台的局部遮蔽预览（绝不二次明文泄露 L3/L4）"""
        if category in ("PASSWORD_SECRET", "JDBC_CREDENTIAL"):
            digest = hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:6]
            return f"[高危凭证已遮蔽#{digest}]"
        return MaskingEngine._strict_mask_core(category, value)

    @staticmethod
    def _strict_mask_core(category: str, value: str) -> str:
        s = value.strip()
        if category == "JDBC_CREDENTIAL":
            # 遮蔽 URI 中的密码段（支持 user:pass@ 与 redis://:pass@ 空用户名形式）及内网 IP
            masked = re.sub(r"(://[^:/@\s]*:)([^@\s]+)(@)", r"\1[REDACTED]\3", s)
            masked = re.sub(r"(password=)([^&\s'\"]+)", r"\1[REDACTED]", masked, flags=re.IGNORECASE)
            masked = RE_INTERNAL_IP.sub(
                lambda m: MaskingEngine._strict_mask_core("INTERNAL_IP", m.group(1)),
                masked,
            )
            if masked == s:
                return "[REDACTED_JDBC_CREDENTIAL]"
            return masked
        if category == "PASSWORD_SECRET":
            return "[REDACTED_SECRET]"
        if category == "BANK_CARD":
            digits = re.sub(r"[\s-]", "", s)
            if len(digits) >= 10:
                return f"{digits[:6]}{'*' * (len(digits) - 10)}{digits[-4:]}"
            return "****" + digits[-4:]
        if category == "ID_CARD_CN":
            if len(s) == 18:
                return f"{s[:6]}********{s[-4:]}"
            return f"{s[:3]}******{s[-2:]}"
        if category == "PHONE_CN":
            if len(s) == 11:
                return f"{s[:3]}****{s[-4:]}"
            return f"{s[:3]}****"
        if category in ("FUND_ACCOUNT", "SHAREHOLDER_CODE"):
            if len(s) >= 6:
                return f"{s[:2]}{'*' * (len(s) - 4)}{s[-2:]}"
            return f"{s[:1]}***{s[-1:]}"
        if category == "CUSTOMER_NAME":
            if len(s) >= 3 and s[:2] in COMPOUND_SURNAMES:
                return s[:2] + "*" * (len(s) - 2)
            if len(s) >= 2:
                return s[0] + "*" * (len(s) - 1)
            return "*"
        if category == "HOME_ADDRESS":
            # 保留省/市级前缀（最多前6字），后续全部掩码
            m = re.match(r"^([\u4e00-\u9fa5]{2,4}(?:省|市|自治区)(?:[\u4e00-\u9fa5]{2,5}(?:市|区|县))?)", s)
            if m:
                prefix = m.group(1)
                return prefix + "********"
            return s[:4] + "********" if len(s) > 4 else "********"
        if category == "EMAIL":
            parts = s.split("@", 1)
            if len(parts) == 2:
                user, dom = parts
                dom_parts = dom.rsplit(".", 1)
                dom_masked = f"***.{dom_parts[1]}" if len(dom_parts) == 2 else "***"
                return f"{user[0]}***@{dom_masked}"
            return "***@***"
        if category == "INTERNAL_IP":
            if ":" in s:
                host, port = s.split(":", 1)
                segs = host.split(".")
                return f"{segs[0]}.*.*.{segs[-1]}:****" if len(segs) == 4 else "[INTERNAL_IP]"
            segs = s.split(".")
            return f"{segs[0]}.*.*.{segs[-1]}" if len(segs) == 4 else "[INTERNAL_IP]"
        if category == "INTERNAL_URL":
            return "[INTERNAL_URL_REDACTED]"
        if category == "USCC":
            return f"{s[:4]}**********{s[-4:]}" if len(s) >= 10 else "**********"
        if category == "FINANCIAL_AMOUNT":
            return MaskingEngine._bucket_amount(s)
        if category == "CUSTOM_SENSITIVE":
            return "[REDACTED_CUSTOM]"
        return "[REDACTED]"

    @staticmethod
    def _bucket_amount(val: str) -> str:
        """将敏感金额转为保留量级的合规区间标签"""
        cleaned = re.sub(r"[,，￥¥元万元\s]", "", val)
        try:
            num = float(cleaned)
        except ValueError:
            return "[金额已脱敏]"
        abs_n = abs(num)
        sign = "-" if num < 0 else ""
        if abs_n < 10_000:
            return f"{sign}[1万以下]"
        if abs_n < 100_000:
            return f"{sign}[1万-10万]"
        if abs_n < 500_000:
            return f"{sign}[10万-50万]"
        if abs_n < 1_000_000:
            return f"{sign}[50万-100万]"
        if abs_n < 5_000_000:
            return f"{sign}[100万-500万]"
        if abs_n < 10_000_000:
            return f"{sign}[500万-1000万]"
        return f"{sign}[1000万以上]"

    def _simulate_mask(self, category: str, value: str) -> str:
        key = (category, value)
        if key in self.forward_map:
            return self.forward_map[key]

        idx = self.sim_counters.get(category, 0) + 1
        self.sim_counters[category] = idx

        if category == "CUSTOMER_NAME":
            sim = f"客户_{idx:03d}"
        elif category == "ID_CARD_CN":
            # 生成保形仿真身份证号（明显仿真段 32050019900101 + 4位序号）
            sim = f"32050019900101{idx:04d}"
        elif category == "PHONE_CN":
            sim = f"1380000{idx:04d}"
        elif category == "FUND_ACCOUNT":
            sim = f"8899{idx:06d}"
        elif category == "SHAREHOLDER_CODE":
            sim = f"A99{idx:07d}"
        elif category == "BANK_CARD":
            sim = f"622200000000000{idx:04d}"
        elif category == "HOME_ADDRESS":
            sim = f"仿真地址_{idx:03d}号"
        elif category == "EMAIL":
            sim = f"user_{idx:03d}@sim.example.com"
        elif category == "INTERNAL_IP":
            sim = f"10.255.{(idx // 250) % 250}.{(idx % 250) + 1}"
        elif category == "INTERNAL_URL":
            sim = f"https://sim-internal-{idx:02d}.example.local"
        elif category == "USCC":
            sim = f"91320500SIM{idx:07d}"
        elif category == "JDBC_CREDENTIAL":
            sim = f"jdbc:simulated://sim-db-{idx:02d}:3306/sim_db?user=sim&password=SIM_PWD_{idx:02d}"
        elif category == "PASSWORD_SECRET":
            sim = f"<SIM_SECRET_{idx:03d}>"
        elif category == "FINANCIAL_AMOUNT":
            sim = self._bucket_amount(value)
        elif category == "CUSTOM_SENSITIVE":
            sim = f"敏感实体_{idx:03d}"
        else:
            sim = f"<SIM_{category}_{idx:03d}>"

        self.forward_map[key] = sim
        # 仅非密钥类允许记录还原映射（防止误将高危密钥写入映射表或可按需还原）
        if category not in ("PASSWORD_SECRET", "JDBC_CREDENTIAL"):
            self.reverse_map[sim] = value
        return sim

    def transform(self, category: str, value: str, custom_replacement: Optional[str] = None) -> str:
        if self.mode == "simulate":
            return self._simulate_mask(category, value)
        if custom_replacement is not None:
            return custom_replacement
        return self._strict_mask_core(category, value)

    def register_propagated_entity(self, category: str, value: str) -> None:
        v = value.strip()
        if category == "CUSTOMER_NAME" and is_likely_cn_name(v):
            self.propagated_entities[v] = category
        elif category in ("FUND_ACCOUNT", "SHAREHOLDER_CODE") and len(v) >= 7:
            self.propagated_entities[v] = category


# ============================================================================
# 4. 文本与单元格核心检测器
# ============================================================================

def detect_spans(
    text: str,
    engine: MaskingEngine,
    col_header: Optional[str] = None,
    enable_propagation: bool = False,
) -> List[SpanMatch]:
    """对单段文本或表格单元格执行高精度确定性敏感项检测，自动处理重叠冲突"""
    if not text or not text.strip():
        return []

    raw_matches: List[SpanMatch] = []
    stripped = text.strip()
    lead_ws = len(text) - len(text.lstrip())
    header_cat = match_header_category(col_header)

    # ---- A. 表格列头整单元格上下文检测（极高精度，解决客户姓名/资金账号/住址等无固定格式字段）----
    if header_cat:
        if header_cat == "CUSTOMER_NAME" and is_likely_cn_name(stripped):
            raw_matches.append(SpanMatch(lead_ws, lead_ws + len(stripped), "CUSTOMER_NAME", stripped, f"列头语义({col_header})", 90))
            engine.register_propagated_entity("CUSTOMER_NAME", stripped)
        elif header_cat == "FUND_ACCOUNT" and re.fullmatch(r"[A-Za-z0-9]{6,14}", stripped):
            raw_matches.append(SpanMatch(lead_ws, lead_ws + len(stripped), "FUND_ACCOUNT", stripped, f"列头语义({col_header})", 92))
            engine.register_propagated_entity("FUND_ACCOUNT", stripped)
        elif header_cat == "SHAREHOLDER_CODE" and re.fullmatch(r"[A-Za-z0-9]{8,12}", stripped):
            raw_matches.append(SpanMatch(lead_ws, lead_ws + len(stripped), "SHAREHOLDER_CODE", stripped, f"列头语义({col_header})", 92))
            engine.register_propagated_entity("SHAREHOLDER_CODE", stripped)
        elif header_cat == "HOME_ADDRESS" and len(stripped) >= 6 and re.search(r"[\u4e00-\u9fa5]", stripped):
            raw_matches.append(SpanMatch(lead_ws, lead_ws + len(stripped), "HOME_ADDRESS", stripped, f"列头语义({col_header})", 88))
        elif header_cat == "ID_CARD_CN" and re.fullmatch(r"[1-9]\d{16}[\dXx]", stripped):
            method = "列头+GB11643校验" if is_valid_cn_id_card(stripped) else f"列头语义({col_header})"
            raw_matches.append(SpanMatch(lead_ws, lead_ws + len(stripped), "ID_CARD_CN", stripped, method, 96))
        elif header_cat == "BANK_CARD" and re.fullmatch(r"[0-9\s-]{16,24}", stripped):
            digits = re.sub(r"[\s-]", "", stripped)
            if 16 <= len(digits) <= 19:
                method = "列头+Luhn校验" if is_valid_luhn(digits) else f"列头语义({col_header})"
                raw_matches.append(SpanMatch(lead_ws, lead_ws + len(stripped), "BANK_CARD", stripped, method, 97))
        elif header_cat == "PASSWORD_SECRET" and len(stripped) >= 4 and not is_placeholder_secret(stripped):
            raw_matches.append(SpanMatch(lead_ws, lead_ws + len(stripped), "PASSWORD_SECRET", stripped, f"列头语义({col_header})", 98))
        elif header_cat == "FINANCIAL_AMOUNT" and engine.mask_amounts:
            if re.fullmatch(r"[+-]?[¥￥]?\s*\d[\d,]*(?:\.\d+)?(?:万元|元)?", stripped):
                raw_matches.append(SpanMatch(lead_ws, lead_ws + len(stripped), "FINANCIAL_AMOUNT", stripped, f"列头语义({col_header})", 70))

    # ---- B. L4 高危凭证检测 ----
    for m in RE_PEM_KEY.finditer(text):
        raw_matches.append(SpanMatch(m.start(), m.end(), "PASSWORD_SECRET", m.group(0), "PEM私钥特征", 100))

    for m in RE_JDBC.finditer(text):
        raw_matches.append(SpanMatch(m.start(), m.end(), "JDBC_CREDENTIAL", m.group(0), "数据库连接串解析", 99))

    for m in RE_TOKEN_PREFIX.finditer(text):
        raw_matches.append(SpanMatch(m.start(), m.end(), "PASSWORD_SECRET", m.group(0), "密钥/JWT令牌特征", 98))

    for m in RE_SECRET_KV.finditer(text):
        val = m.group("val")
        if not is_placeholder_secret(val):
            raw_matches.append(SpanMatch(m.start("val"), m.end("val"), "PASSWORD_SECRET", val, "键值上下文规则", 95))

    # ---- C. 强校验结构化敏感项检测 ----
    for m in RE_BANK_CARD.finditer(text):
        val = m.group(1)
        if is_valid_luhn(val):
            raw_matches.append(SpanMatch(m.start(1), m.end(1), "BANK_CARD", val, "BIN+Luhn校验", 96))

    for m in RE_ID_CARD.finditer(text):
        val = m.group(1)
        if is_valid_cn_id_card(val):
            raw_matches.append(SpanMatch(m.start(1), m.end(1), "ID_CARD_CN", val, "GB11643 Mod-11校验", 95))

    for m in RE_PHONE_CN.finditer(text):
        raw_matches.append(SpanMatch(m.start(1), m.end(1), "PHONE_CN", m.group(1), "大陆号段边界正则", 90))

    for m in RE_SH_SHAREHOLDER.finditer(text):
        raw_matches.append(SpanMatch(m.start(1), m.end(1), "SHAREHOLDER_CODE", m.group(1), "沪市股东代码正则", 86))

    for m in RE_EMAIL.finditer(text):
        raw_matches.append(SpanMatch(m.start(1), m.end(1), "EMAIL", m.group(1), "标准邮箱正则", 84))

    for m in RE_INTERNAL_URL.finditer(text):
        raw_matches.append(SpanMatch(m.start(0), m.end(0), "INTERNAL_URL", m.group(0), "内网域名特征", 82))

    if engine.rule_config._internal_domain_regex is not None:
        for m in engine.rule_config._internal_domain_regex.finditer(text):
            raw_matches.append(SpanMatch(m.start(0), m.end(0), "INTERNAL_URL", m.group(0), "自定义内网域名规则", 83))

    for m in RE_INTERNAL_IP.finditer(text):
        val = m.group(1)
        if is_valid_ipv4_with_port(val):
            raw_matches.append(SpanMatch(m.start(1), m.end(1), "INTERNAL_IP", val, "RFC1918私网正则", 80))

    for m in RE_USCC.finditer(text):
        raw_matches.append(SpanMatch(m.start(1), m.end(1), "USCC", m.group(1), "统一社会信用代码正则", 78))

    # ---- C2. 用户自定义正则与自定义敏感词 ----
    for rule in engine.rule_config.custom_regexes:
        for m in rule.pattern.finditer(text):
            val = m.group(0)
            if val:
                raw_matches.append(
                    SpanMatch(
                        m.start(),
                        m.end(),
                        "CUSTOM_SENSITIVE",
                        val,
                        f"自定义正则({rule.name})",
                        85,
                        custom_level=rule.level,
                        custom_name=rule.name,
                        custom_replacement=rule.replacement,
                    )
                )

    for word in sorted(engine.rule_config.custom_words, key=len, reverse=True):
        start_pos = 0
        while True:
            idx = text.find(word, start_pos)
            if idx == -1:
                break
            end_pos = idx + len(word)
            raw_matches.append(SpanMatch(idx, end_pos, "CUSTOM_SENSITIVE", word, "自定义敏感词", 85))
            start_pos = end_pos

    # ---- D. 文本 KV 标签上下文检测 ----
    for cat, pat in KV_PATTERNS:
        for m in pat.finditer(text):
            val = m.group("val")
            if cat == "CUSTOMER_NAME" and not is_likely_cn_name(val):
                continue
            raw_matches.append(SpanMatch(m.start("val"), m.end("val"), cat, val, "KV标签上下文", 89))
            engine.register_propagated_entity(cat, val)

    # ---- E. 第二遍：文档内已识别实体跨段落/跨Sheet联动传播 ----
    if enable_propagation and engine.propagated_entities:
        for ent_val, ent_cat in sorted(engine.propagated_entities.items(), key=lambda kv: -len(kv[0])):
            start_pos = 0
            while True:
                idx = text.find(ent_val, start_pos)
                if idx == -1:
                    break
                end_pos = idx + len(ent_val)
                # 数字类实体需确保左右非数字，避免误伤更长数字串
                if ent_val.isdigit():
                    left_ok = idx == 0 or not text[idx - 1].isdigit()
                    right_ok = end_pos == len(text) or not text[end_pos].isdigit()
                    if not (left_ok and right_ok):
                        start_pos = end_pos
                        continue
                raw_matches.append(SpanMatch(idx, end_pos, ent_cat, ent_val, "文档内实体联动传播", 75))
                start_pos = end_pos

    # ---- F. 冲突消解（按优先级高 -> 跨度长 -> 位置靠前）与白名单过滤 ----
    whitelist = engine.rule_config.whitelist_words
    raw_matches.sort(key=lambda x: (-x.priority, -(x.end - x.start), x.start))
    selected: List[SpanMatch] = []
    for cand in raw_matches:
        if whitelist and cand.value.strip() in whitelist:
            continue
        if any(not (cand.end <= s.start or cand.start >= s.end) for s in selected):
            continue
        selected.append(cand)
    selected.sort(key=lambda x: x.start)
    return selected


def apply_span_replacements(
    text: str,
    matches: List[SpanMatch],
    engine: MaskingEngine,
    location: str,
    findings: List[Finding],
) -> Tuple[str, bool]:
    """根据检测跨度生成脱敏后文本并记录核验条目"""
    if not matches:
        return text, False

    out_parts: List[str] = []
    cursor = 0
    changed = False

    for m in matches:
        out_parts.append(text[cursor:m.start])
        masked = engine.transform(m.category, m.value, custom_replacement=m.custom_replacement)
        out_parts.append(masked)
        if masked != m.value:
            changed = True
        meta = CATEGORY_META[m.category]
        findings.append(
            Finding(
                location=location,
                category=m.category,
                category_name=m.custom_name or meta["name"],
                level=m.custom_level or meta["level"],
                method=m.method,
                safe_preview=engine.safe_preview(m.category, m.value),
                masked_value=masked,
                basis=meta["basis"],
            )
        )
        cursor = m.end

    out_parts.append(text[cursor:])
    return "".join(out_parts), changed


# ============================================================================
# 5. 无损多格式文件处理器（纯 Python 标准库实现）
# ============================================================================

def _register_xml_namespaces(xml_bytes: bytes) -> None:
    """从原始 XML 字节提取全部 xmlns 声明并注册，确保写回时不破坏 Office 前缀"""
    try:
        head = xml_bytes[:8192].decode("utf-8", errors="ignore")
    except Exception:
        return
    for prefix, uri in re.findall(r'xmlns(?::([A-Za-z0-9_.-]+))?="([^"]+)"', head):
        ET.register_namespace(prefix or "", uri)


def _serialize_ooxml(root: ET.Element, orig_bytes: bytes) -> bytes:
    """保留原始 XML 命名空间与声明头序列化 OOXML"""
    _register_xml_namespaces(orig_bytes)
    xml_body = ET.tostring(root, encoding="utf-8", xml_declaration=False)
    return b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' + xml_body


def _split_cell_ref(ref: str) -> Tuple[str, int]:
    """拆分 Excel 单元格坐标，例如 'C12' -> ('C', 12)"""
    m = re.match(r"^([A-Z]+)(\d+)$", ref or "")
    if not m:
        return ("", 0)
    return (m.group(1), int(m.group(2)))


def _detect_header_row(rows_data: List[Tuple[int, Dict[str, str]]]) -> Tuple[int, Dict[str, str]]:
    """在前 5 行中自动识别最像表头的行，返回 (header_row_idx, {col_letter: header_text})"""
    best_row = -1
    best_score = -1
    best_map: Dict[str, str] = {}
    for row_idx, cell_map in rows_data[:5]:
        score = sum(1 for val in cell_map.values() if match_header_category(val) is not None)
        if score > best_score:
            best_score = score
            best_row = row_idx
            best_map = cell_map
    if best_score > 0:
        return best_row, best_map
    if rows_data:
        return rows_data[0][0], rows_data[0][1]
    return -1, {}


def _get_xlsx_sheet_names(zf: zipfile.ZipFile) -> Dict[str, str]:
    """解析 xl/workbook.xml 与 rels，建立 'xl/worksheets/sheet1.xml' -> 中文Sheet名 映射"""
    mapping: Dict[str, str] = {}
    if "xl/workbook.xml" not in zf.namelist():
        return mapping
    rel_map: Dict[str, str] = {}
    rels_path = "xl/_rels/workbook.xml.rels"
    if rels_path in zf.namelist():
        rels_root = ET.fromstring(zf.read(rels_path))
        for rel in rels_root:
            rid = rel.attrib.get("Id", "")
            target = rel.attrib.get("Target", "")
            if rid and target:
                norm = target.lstrip("/")
                if not norm.startswith("xl/"):
                    norm = "xl/" + norm
                rel_map[rid] = norm
    wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
    for elem in wb_root.iter():
        if elem.tag.endswith("}sheet") or elem.tag == "sheet":
            name = elem.attrib.get("name", "")
            rid = ""
            for k, v in elem.attrib.items():
                if k.endswith("}id") or k == "r:id":
                    rid = v
                    break
            if rid in rel_map and name:
                mapping[rel_map[rid]] = name
    return mapping


def _read_shared_strings(zf: zipfile.ZipFile) -> List[str]:
    if "xl/sharedStrings.xml" not in zf.namelist():
        return []
    root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
    strings: List[str] = []
    for si in root:
        if si.tag.endswith("}si") or si.tag == "si":
            parts = [t.text or "" for t in si.iter() if t.tag.endswith("}t") or t.tag == "t"]
            strings.append("".join(parts))
    return strings


def _extract_xlsx_cell_text(cell: ET.Element, shared_strings: List[str]) -> Tuple[str, bool]:
    """提取单元格显示文本，并返回是否为公式单元格"""
    has_formula = any(child.tag.endswith("}f") or child.tag == "f" for child in cell)
    if has_formula:
        return "", True
    ctype = cell.attrib.get("t", "")
    if ctype == "s":
        v = next((c for c in cell if c.tag.endswith("}v") or c.tag == "v"), None)
        if v is not None and v.text and v.text.isdigit():
            idx = int(v.text)
            if 0 <= idx < len(shared_strings):
                return shared_strings[idx], False
        return "", False
    if ctype == "inlineStr":
        parts = [t.text or "" for t in cell.iter() if t.tag.endswith("}t") or t.tag == "t"]
        return "".join(parts), False
    v = next((c for c in cell if c.tag.endswith("}v") or c.tag == "v"), None)
    if v is not None and v.text is not None:
        return v.text, False
    return "", False


def _set_xlsx_cell_inline_str(cell: ET.Element, new_text: str) -> None:
    """无损修改 Excel 单元格文本为 inlineStr，完整保留 r（坐标）与 s（样式索引）"""
    ns = ""
    if cell.tag.startswith("{"):
        ns = cell.tag.split("}")[0] + "}"
    # 移除原有的 <v> 或 <is>
    for child in list(cell):
        if child.tag.endswith("}v") or child.tag == "v" or child.tag.endswith("}is") or child.tag == "is":
            cell.remove(child)
    cell.attrib["t"] = "inlineStr"
    is_el = ET.SubElement(cell, f"{ns}is")
    t_el = ET.SubElement(is_el, f"{ns}t")
    if new_text != new_text.strip() or "\n" in new_text:
        t_el.attrib["{http://www.w3.org/XML/1998/namespace}space"] = "preserve"
    t_el.text = new_text


def _scrub_ooxml_metadata(
    zin: zipfile.ZipFile,
    modified_xml: Dict[str, bytes],
    stats: Dict[str, int],
) -> None:
    """清除 Office 文档属性中的作者/修改者/公司等个人元数据，防止隐性身份泄露"""
    core_tags = {"creator", "lastModifiedBy", "title", "subject", "description", "keywords"}
    app_tags = {"Company", "Manager", "HyperlinkBase"}

    for part, target_tags in (("docProps/core.xml", core_tags), ("docProps/app.xml", app_tags)):
        if part not in zin.namelist():
            continue
        orig_bytes = zin.read(part)
        try:
            root = ET.fromstring(orig_bytes)
        except ET.ParseError:
            continue
        changed = False
        for elem in root.iter():
            local_tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
            if local_tag in target_tags and elem.text and elem.text.strip():
                elem.text = ""
                changed = True
        if changed:
            modified_xml[part] = _serialize_ooxml(root, orig_bytes)
            stats["scrubbed_metadata_files"] = stats.get("scrubbed_metadata_files", 0) + 1


def _scrub_xlsx_shared_strings(
    zin: zipfile.ZipFile,
    referenced_indices: Set[int],
    modified_xml: Dict[str, bytes],
    stats: Dict[str, int],
) -> None:
    """
    安全清理 xl/sharedStrings.xml：
    将所有已被改为 inlineStr（不再被任何单元格引用）的 <si> 节点清空为空字符串，
    同时保持槽位数量与未改动索引 100% 不偏移，彻底杜绝解压 .xlsx 还原原始明文的风险。
    """
    ss_path = "xl/sharedStrings.xml"
    if ss_path not in zin.namelist():
        return
    orig_bytes = zin.read(ss_path)
    root = ET.fromstring(orig_bytes)
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"

    cleared = 0
    si_idx = 0
    for child in list(root):
        if not (child.tag.endswith("}si") or child.tag == "si"):
            continue
        if si_idx not in referenced_indices:
            has_text = any((t.text or "") for t in child.iter() if t.tag.endswith("}t") or t.tag == "t")
            if has_text:
                for sub in list(child):
                    child.remove(sub)
                t_el = ET.SubElement(child, f"{ns}t")
                t_el.text = ""
                cleared += 1
        si_idx += 1

    if cleared > 0:
        modified_xml[ss_path] = _serialize_ooxml(root, orig_bytes)
        stats["scrubbed_shared_strings"] = cleared


def _enable_xlsx_full_calc_on_load(zin: zipfile.ZipFile, modified_xml: Dict[str, bytes]) -> None:
    """当清除了含敏公式缓存 <v> 时，在 xl/workbook.xml 中标记 fullCalcOnLoad=1 确保打开自动重算"""
    wb_path = "xl/workbook.xml"
    if wb_path not in zin.namelist():
        return
    orig_bytes = modified_xml.get(wb_path, zin.read(wb_path))
    root = ET.fromstring(orig_bytes)
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"
    calc_pr = next((el for el in root.iter() if el.tag.endswith("}calcPr") or el.tag == "calcPr"), None)
    if calc_pr is None:
        calc_pr = ET.SubElement(root, f"{ns}calcPr")
    calc_pr.attrib["fullCalcOnLoad"] = "1"
    modified_xml[wb_path] = _serialize_ooxml(root, orig_bytes)


def process_xlsx(
    input_path: Path,
    output_path: Optional[Path],
    engine: MaskingEngine,
    findings: List[Finding],
    stats: Dict[str, int],
) -> None:
    """无损处理 Excel (.xlsx)：保留样式/列宽/多Sheet/公式，彻底清理 sharedStrings/批注/缓存与元数据"""
    with zipfile.ZipFile(input_path, "r") as zin:
        sheet_names = _get_xlsx_sheet_names(zin)
        shared_strings = _read_shared_strings(zin)
        sheet_files = sorted(
            n for n in zin.namelist()
            if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n)
        )
        comment_files = sorted(
            n for n in zin.namelist()
            if re.fullmatch(r"xl/comments\d*\.xml", n)
        )

        # 第一遍：解析各 Sheet 结构、识别表头并收集实体传播集合
        parsed_sheets: Dict[str, Tuple[bytes, ET.Element, int, Dict[str, str]]] = {}
        for sf in sheet_files:
            orig_bytes = zin.read(sf)
            root = ET.fromstring(orig_bytes)
            rows_preview: List[Tuple[int, Dict[str, str]]] = []
            for row in root.iter():
                if not (row.tag.endswith("}row") or row.tag == "row"):
                    continue
                r_idx = int(row.attrib.get("r", "0") or "0")
                row_map: Dict[str, str] = {}
                for cell in row:
                    if not (cell.tag.endswith("}c") or cell.tag == "c"):
                        continue
                    col_l, _ = _split_cell_ref(cell.attrib.get("r", ""))
                    txt, is_f = _extract_xlsx_cell_text(cell, shared_strings)
                    if is_f:
                        stats["preserved_formulas"] = stats.get("preserved_formulas", 0) + 1
                    elif txt:
                        row_map[col_l] = txt
                if row_map:
                    rows_preview.append((r_idx, row_map))

            hdr_row_idx, hdr_map = _detect_header_row(rows_preview)
            parsed_sheets[sf] = (orig_bytes, root, hdr_row_idx, hdr_map)

            # 预扫描一次，提取跨 Sheet 传播实体（客户姓名/资金账号等）
            for r_idx, row_map in rows_preview:
                if r_idx == hdr_row_idx:
                    continue
                for col_l, txt in row_map.items():
                    detect_spans(txt, engine, col_header=hdr_map.get(col_l), enable_propagation=False)

        # 第二遍：正式检测与无损替换，同时统计仍被引用的 sharedStrings 索引与公式缓存风险
        modified_xml: Dict[str, bytes] = {}
        referenced_ss_indices: Set[int] = set()
        cleared_formula_caches = 0

        for sf in sheet_files:
            orig_bytes, root, hdr_row_idx, hdr_map = parsed_sheets[sf]
            sname = sheet_names.get(sf, Path(sf).stem)
            sheet_changed = False

            for row in root.iter():
                if not (row.tag.endswith("}row") or row.tag == "row"):
                    continue
                r_idx = int(row.attrib.get("r", "0") or "0")
                is_hdr_row = (r_idx == hdr_row_idx)
                for cell in row:
                    if not (cell.tag.endswith("}c") or cell.tag == "c"):
                        continue
                    ref = cell.attrib.get("r", "")
                    col_l, _ = _split_cell_ref(ref)
                    txt, is_f = _extract_xlsx_cell_text(cell, shared_strings)
                    if is_f:
                        # 检查公式单元格的缓存结果 <v> 是否残留敏感明文（如 =A2&"-"&B2）
                        v_el = next((c for c in cell if c.tag.endswith("}v") or c.tag == "v"), None)
                        if v_el is not None and v_el.text:
                            cached_val = v_el.text
                            is_num_cache = bool(re.fullmatch(r"[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?", cached_val.strip()))
                            has_sensitive_cache = bool(detect_spans(cached_val, engine, enable_propagation=True))
                            if has_sensitive_cache or (not is_num_cache) or engine.mask_amounts:
                                if output_path is not None:
                                    cell.remove(v_el)
                                    if cell.attrib.get("t") == "str":
                                        cell.attrib.pop("t", None)
                                    sheet_changed = True
                                    cleared_formula_caches += 1
                        continue
                    if not txt:
                        continue
                    col_hdr = None if is_hdr_row else hdr_map.get(col_l)
                    matches = detect_spans(txt, engine, col_header=col_hdr, enable_propagation=True)
                    if not matches:
                        # 记录仍被引用的安全 sharedString 索引
                        if cell.attrib.get("t") == "s":
                            v_el = next((c for c in cell if c.tag.endswith("}v") or c.tag == "v"), None)
                            if v_el is not None and v_el.text and v_el.text.isdigit():
                                referenced_ss_indices.add(int(v_el.text))
                        # 若为敏感金额列且未开启 mask_amounts，记录合规提醒
                        if not is_hdr_row and match_header_category(col_hdr) == "FINANCIAL_AMOUNT" and not engine.mask_amounts:
                            stats["flagged_amount_cells"] = stats.get("flagged_amount_cells", 0) + 1
                        continue
                    loc = f"Sheet[{sname}]!{ref}" + (f"({col_hdr})" if col_hdr else "")
                    new_txt, changed = apply_span_replacements(txt, matches, engine, loc, findings)
                    if changed and output_path is not None:
                        _set_xlsx_cell_inline_str(cell, new_txt)
                        sheet_changed = True
                    elif cell.attrib.get("t") == "s":
                        v_el = next((c for c in cell if c.tag.endswith("}v") or c.tag == "v"), None)
                        if v_el is not None and v_el.text and v_el.text.isdigit():
                            referenced_ss_indices.add(int(v_el.text))

            if sheet_changed:
                modified_xml[sf] = _serialize_ooxml(root, orig_bytes)

        # 处理 Excel 单元格批注 (xl/comments*.xml)
        for cf in comment_files:
            orig_bytes = zin.read(cf)
            try:
                c_root = ET.fromstring(orig_bytes)
            except ET.ParseError:
                continue
            cf_changed = False
            for cmt in c_root.iter():
                if not (cmt.tag.endswith("}comment") or cmt.tag == "comment"):
                    continue
                cref = cmt.attrib.get("ref", "")
                t_nodes = [t for t in cmt.iter() if t.tag.endswith("}t") or t.tag == "t"]
                if not t_nodes:
                    continue
                full_txt = "".join(t.text or "" for t in t_nodes)
                matches = detect_spans(full_txt, engine, enable_propagation=True)
                if matches:
                    loc = f"{Path(cf).stem}!{cref}" if cref else Path(cf).stem
                    changed = _rewrite_paragraph_runs(t_nodes, matches, engine, loc, findings, output_path is not None)
                    cf_changed = cf_changed or changed
            if cf_changed:
                modified_xml[cf] = _serialize_ooxml(c_root, orig_bytes)

        if output_path is not None:
            # P0 安全修复：彻底清理 sharedStrings.xml 中已不再被引用的原始明文敏感字符串
            _scrub_xlsx_shared_strings(zin, referenced_ss_indices, modified_xml, stats)
            if cleared_formula_caches > 0:
                stats["cleared_formula_caches"] = cleared_formula_caches
                _enable_xlsx_full_calc_on_load(zin, modified_xml)
            if engine.rule_config.scrub_metadata:
                _scrub_ooxml_metadata(zin, modified_xml, stats)

            output_path.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
                for item in zin.infolist():
                    data = modified_xml.get(item.filename, zin.read(item.filename))
                    zout.writestr(item, data)


def _rewrite_paragraph_runs(
    t_nodes: List[ET.Element],
    matches: List[SpanMatch],
    engine: MaskingEngine,
    location: str,
    findings: List[Finding],
    do_modify: bool,
) -> bool:
    """段落级 Run 无损回写算法：支持跨越多个 <w:t> / <a:t> 节点的敏感词精准替换，完整保留字体/加粗/颜色"""
    if not t_nodes or not matches:
        return False

    # 构建每个节点在拼接字符串中的区间
    spans_info: List[Tuple[ET.Element, int, int, str]] = []
    pos = 0
    for node in t_nodes:
        txt = node.text or ""
        spans_info.append((node, pos, pos + len(txt), txt))
        pos += len(txt)

    # 先计算所有替换内容并写入 findings
    replacements: List[Tuple[int, int, str]] = []
    for m in matches:
        masked = engine.transform(m.category, m.value, custom_replacement=m.custom_replacement)
        meta = CATEGORY_META[m.category]
        findings.append(
            Finding(
                location=location,
                category=m.category,
                category_name=m.custom_name or meta["name"],
                level=m.custom_level or meta["level"],
                method=m.method,
                safe_preview=engine.safe_preview(m.category, m.value),
                masked_value=masked,
                basis=meta["basis"],
            )
        )
        if masked != m.value:
            replacements.append((m.start, m.end, masked))

    if not do_modify or not replacements:
        return False

    # 将每个节点的新文本按字符映射重写（倒序替换，索引零偏移）
    node_texts = [item[3] for item in spans_info]
    for rep_start, rep_end, rep_val in reversed(replacements):
        inserted = False
        for i, (node, n_start, n_end, _) in enumerate(spans_info):
            if n_end <= rep_start or n_start >= rep_end:
                continue
            ov_start = max(rep_start, n_start) - n_start
            ov_end = min(rep_end, n_end) - n_start
            cur = node_texts[i]
            if not inserted:
                node_texts[i] = cur[:ov_start] + rep_val + cur[ov_end:]
                inserted = True
            else:
                node_texts[i] = cur[:ov_start] + cur[ov_end:]

    for i, (node, _, _, _) in enumerate(spans_info):
        new_t = node_texts[i]
        node.text = new_t
        if new_t and (new_t[0].isspace() or new_t[-1].isspace()):
            node.attrib["{http://www.w3.org/XML/1998/namespace}space"] = "preserve"
    return True


def _iter_docx_paragraphs_with_context(root: ET.Element, part_label: str) -> List[Tuple[str, Optional[str], List[ET.Element]]]:
    """遍历 Word XML 中的所有段落，对表格单元格自动关联表头列上下文"""
    result: List[Tuple[str, Optional[str], List[ET.Element]]] = []
    tbl_p_ids: Set[int] = set()

    # 1. 先遍历所有表格，提取列头上下文
    tbl_idx = 0
    for tbl in root.iter():
        if not (tbl.tag.endswith("}tbl") or tbl.tag == "tbl"):
            continue
        tbl_idx += 1
        rows = [c for c in tbl if c.tag.endswith("}tr") or c.tag == "tr"]
        headers: Dict[int, str] = {}
        for r_i, tr in enumerate(rows):
            cells = [c for c in tr if c.tag.endswith("}tc") or c.tag == "tc"]
            for c_i, tc in enumerate(cells):
                p_list = [p for p in tc.iter() if p.tag.endswith("}p") or p.tag == "p"]
                cell_full = "".join(
                    (t.text or "") for p in p_list for t in p.iter() if t.tag.endswith("}t") or t.tag == "t"
                ).strip()
                if r_i == 0:
                    headers[c_i] = cell_full
                    for p in p_list:
                        tbl_p_ids.add(id(p))
                    continue
                col_hdr = headers.get(c_i)
                for p in p_list:
                    tbl_p_ids.add(id(p))
                    t_nodes = [t for t in p.iter() if t.tag.endswith("}t") or t.tag == "t"]
                    if t_nodes:
                        loc = f"{part_label}/表格{tbl_idx}第{r_i + 1}行" + (f"({col_hdr})" if col_hdr else f"第{c_i + 1}列")
                        result.append((loc, col_hdr, t_nodes))

    # 2. 遍历非表格段落
    p_idx = 0
    for p in root.iter():
        if not (p.tag.endswith("}p") or p.tag == "p"):
            continue
        if id(p) in tbl_p_ids:
            continue
        p_idx += 1
        t_nodes = [t for t in p.iter() if t.tag.endswith("}t") or t.tag == "t"]
        if t_nodes:
            result.append((f"{part_label}/第{p_idx}段", None, t_nodes))
    return result


def process_docx(
    input_path: Path,
    output_path: Optional[Path],
    engine: MaskingEngine,
    findings: List[Finding],
    stats: Dict[str, int],
) -> None:
    """无损处理 Word (.docx)：支持正文、表格列上下文、页眉、页脚、批注、脚注与尾注"""
    with zipfile.ZipFile(input_path, "r") as zin:
        target_parts = [
            n for n in zin.namelist()
            if n == "word/document.xml"
            or re.fullmatch(r"word/(?:header|footer)\d*\.xml", n)
            or n in ("word/comments.xml", "word/footnotes.xml", "word/endnotes.xml")
        ]
        parsed_parts: Dict[str, Tuple[bytes, ET.Element, List[Tuple[str, Optional[str], List[ET.Element]]]]] = {}

        # 第一遍：收集全篇实体用于联动传播
        for part in target_parts:
            orig_bytes = zin.read(part)
            root = ET.fromstring(orig_bytes)
            label = "正文" if part == "word/document.xml" else Path(part).stem
            paragraphs = _iter_docx_paragraphs_with_context(root, label)
            parsed_parts[part] = (orig_bytes, root, paragraphs)
            for _, col_hdr, t_nodes in paragraphs:
                full_txt = "".join(t.text or "" for t in t_nodes)
                detect_spans(full_txt, engine, col_header=col_hdr, enable_propagation=False)

        # 第二遍：正式检测与无损回写
        modified_xml: Dict[str, bytes] = {}
        for part in target_parts:
            orig_bytes, root, paragraphs = parsed_parts[part]
            part_changed = False
            for loc, col_hdr, t_nodes in paragraphs:
                full_txt = "".join(t.text or "" for t in t_nodes)
                matches = detect_spans(full_txt, engine, col_header=col_hdr, enable_propagation=True)
                if matches:
                    changed = _rewrite_paragraph_runs(t_nodes, matches, engine, loc, findings, output_path is not None)
                    part_changed = part_changed or changed
            if part_changed:
                modified_xml[part] = _serialize_ooxml(root, orig_bytes)

        if output_path is not None:
            if engine.rule_config.scrub_metadata:
                _scrub_ooxml_metadata(zin, modified_xml, stats)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
                for item in zin.infolist():
                    data = modified_xml.get(item.filename, zin.read(item.filename))
                    zout.writestr(item, data)


def _iter_pptx_paragraphs_with_context(root: ET.Element, part_label: str) -> List[Tuple[str, Optional[str], List[ET.Element]]]:
    """遍历 PowerPoint XML 中的表格与文本框段落，为表格单元格自动关联表头列上下文"""
    result: List[Tuple[str, Optional[str], List[ET.Element]]] = []
    tbl_p_ids: Set[int] = set()

    # 1. 先遍历所有 DrawingML 表格 (<a:tbl>)，提取首行表头
    tbl_idx = 0
    for tbl in root.iter():
        if not (tbl.tag.endswith("}tbl") or tbl.tag == "tbl"):
            continue
        tbl_idx += 1
        rows = [c for c in tbl if c.tag.endswith("}tr") or c.tag == "tr"]
        headers: Dict[int, str] = {}
        for r_i, tr in enumerate(rows):
            cells = [c for c in tr if c.tag.endswith("}tc") or c.tag == "tc"]
            for c_i, tc in enumerate(cells):
                p_list = [p for p in tc.iter() if p.tag.endswith("}p") or p.tag == "p"]
                cell_full = "".join(
                    (t.text or "") for p in p_list for t in p.iter() if t.tag.endswith("}t") or t.tag == "t"
                ).strip()
                if r_i == 0:
                    headers[c_i] = cell_full
                    for p in p_list:
                        tbl_p_ids.add(id(p))
                    continue
                col_hdr = headers.get(c_i)
                for p in p_list:
                    tbl_p_ids.add(id(p))
                    t_nodes = [t for t in p.iter() if t.tag.endswith("}t") or t.tag == "t"]
                    if t_nodes:
                        loc = f"{part_label}/表格{tbl_idx}第{r_i + 1}行" + (f"({col_hdr})" if col_hdr else f"第{c_i + 1}列")
                        result.append((loc, col_hdr, t_nodes))

    # 2. 遍历非表格文本框段落
    p_idx = 0
    for p in root.iter():
        if not (p.tag.endswith("}p") or p.tag == "p"):
            continue
        if id(p) in tbl_p_ids:
            continue
        t_nodes = [t for t in p.iter() if t.tag.endswith("}t") or t.tag == "t"]
        if t_nodes:
            p_idx += 1
            result.append((f"{part_label}/文本框{p_idx}", None, t_nodes))
    return result


def process_pptx(
    input_path: Path,
    output_path: Optional[Path],
    engine: MaskingEngine,
    findings: List[Finding],
    stats: Dict[str, int],
) -> None:
    """无损处理 PowerPoint (.pptx)：支持幻灯片正文、表格列上下文与演讲者备注"""
    with zipfile.ZipFile(input_path, "r") as zin:
        target_parts = sorted(
            n for n in zin.namelist()
            if re.fullmatch(r"ppt/(?:slides/slide|notesSlides/notesSlide)\d+\.xml", n)
        )
        parsed_parts: Dict[str, Tuple[bytes, ET.Element, List[Tuple[str, Optional[str], List[ET.Element]]]]] = {}

        for part in target_parts:
            orig_bytes = zin.read(part)
            root = ET.fromstring(orig_bytes)
            label = Path(part).stem
            paragraphs = _iter_pptx_paragraphs_with_context(root, label)
            parsed_parts[part] = (orig_bytes, root, paragraphs)
            for _, col_hdr, t_nodes in paragraphs:
                detect_spans("".join(t.text or "" for t in t_nodes), engine, col_header=col_hdr, enable_propagation=False)

        modified_xml: Dict[str, bytes] = {}
        for part in target_parts:
            orig_bytes, root, paragraphs = parsed_parts[part]
            part_changed = False
            for loc, col_hdr, t_nodes in paragraphs:
                full_txt = "".join(t.text or "" for t in t_nodes)
                matches = detect_spans(full_txt, engine, col_header=col_hdr, enable_propagation=True)
                if matches:
                    changed = _rewrite_paragraph_runs(t_nodes, matches, engine, loc, findings, output_path is not None)
                    part_changed = part_changed or changed
            if part_changed:
                modified_xml[part] = _serialize_ooxml(root, orig_bytes)

        if output_path is not None:
            if engine.rule_config.scrub_metadata:
                _scrub_ooxml_metadata(zin, modified_xml, stats)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
                for item in zin.infolist():
                    data = modified_xml.get(item.filename, zin.read(item.filename))
                    zout.writestr(item, data)


def _read_text_auto_encoding(path: Path) -> Tuple[str, str]:
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "gb18030", "gbk"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8"


def process_csv_tsv(
    input_path: Path,
    output_path: Optional[Path],
    engine: MaskingEngine,
    findings: List[Finding],
    stats: Dict[str, int],
) -> None:
    """处理 CSV / TSV：自动识别编码与表头列上下文，输出 UTF-8-BOM 防止 Windows Excel 乱码"""
    text, _ = _read_text_auto_encoding(input_path)
    delimiter = "\t" if input_path.suffix.lower() == ".tsv" else ","
    rows = list(csv.reader(io.StringIO(text), delimiter=delimiter))
    if not rows:
        return

    headers = rows[0]
    # 第一遍：收集传播实体
    for r in rows[1:]:
        for c_i, val in enumerate(r):
            col_hdr = headers[c_i] if c_i < len(headers) else None
            detect_spans(val, engine, col_header=col_hdr, enable_propagation=False)

    # 第二遍：检测与替换
    out_rows: List[List[str]] = [headers]
    for r_idx, r in enumerate(rows[1:], start=2):
        new_row = list(r)
        for c_i, val in enumerate(r):
            col_hdr = headers[c_i] if c_i < len(headers) else None
            matches = detect_spans(val, engine, col_header=col_hdr, enable_propagation=True)
            if not matches:
                if match_header_category(col_hdr) == "FINANCIAL_AMOUNT" and not engine.mask_amounts:
                    stats["flagged_amount_cells"] = stats.get("flagged_amount_cells", 0) + 1
                continue
            loc = f"第{r_idx}行" + (f"[{col_hdr}]" if col_hdr else f"第{c_i + 1}列")
            new_val, _ = apply_span_replacements(val, matches, engine, loc, findings)
            new_row[c_i] = new_val
        out_rows.append(new_row)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f, delimiter=delimiter)
            writer.writerows(out_rows)


def process_plain_text_content(
    content: str,
    engine: MaskingEngine,
    findings: List[Finding],
    stats: Dict[str, int],
) -> str:
    """处理纯文本内容（支持多行 PEM 私钥块拦截 + 逐行高精度检测与实体传播）"""
    # 0. 全文级多行高危块检测（如多行 PEM 私钥块），同时保留原始行号映射
    pem_matches = list(RE_PEM_KEY.finditer(content))
    segments: List[Tuple[int, str]] = []  # (orig_line_no, line_text)
    if pem_matches:
        cursor = 0
        orig_line = 1
        out_chunks: List[Tuple[int, str, bool]] = []  # (orig_line, text, is_already_masked_pem)
        meta = CATEGORY_META["PASSWORD_SECRET"]
        for m in pem_matches:
            before = content[cursor:m.start()]
            if before:
                out_chunks.append((orig_line, before, False))
                orig_line += before.count("\n")
            pem_val = m.group(0)
            start_ln = orig_line
            end_ln = orig_line + pem_val.count("\n")
            masked = engine.transform("PASSWORD_SECRET", pem_val)
            loc = f"第{start_ln}行" if start_ln == end_ln else f"第{start_ln}-{end_ln}行"
            findings.append(
                Finding(
                    location=loc,
                    category="PASSWORD_SECRET",
                    category_name=meta["name"],
                    level=meta["level"],
                    method="PEM私钥特征",
                    safe_preview=engine.safe_preview("PASSWORD_SECRET", pem_val),
                    masked_value=masked,
                    basis=meta["basis"],
                )
            )
            out_chunks.append((start_ln, masked, True))
            orig_line = end_ln
            cursor = m.end()
        tail = content[cursor:]
        if tail:
            out_chunks.append((orig_line, tail, False))

        # 重组带原始行号的行序列（将替换后的 PEM 文本自然衔接回原行）
        merged_lines: List[Tuple[int, str]] = []
        buf = ""
        buf_ln = 1
        for ln, chunk, is_pem in out_chunks:
            if not buf:
                buf_ln = ln
            if is_pem:
                buf += chunk
                continue
            parts = chunk.splitlines(keepends=True)
            for idx_p, part in enumerate(parts):
                if idx_p == 0:
                    buf += part
                    if part.endswith(("\n", "\r")):
                        merged_lines.append((buf_ln, buf))
                        buf = ""
                else:
                    merged_lines.append((ln + idx_p, part))
        if buf:
            merged_lines.append((buf_ln, buf))
        segments = merged_lines
    else:
        segments = [(idx, line) for idx, line in enumerate(content.splitlines(keepends=True), start=1)]

    # 第一遍：预扫构建文档内实体传播集
    for _, line in segments:
        detect_spans(line, engine, enable_propagation=False)

    # 第二遍：逐行精准替换
    out_lines: List[str] = []
    for line_no, line in segments:
        matches = detect_spans(line, engine, enable_propagation=True)
        if not matches:
            out_lines.append(line)
            continue
        new_line, _ = apply_span_replacements(line, matches, engine, f"第{line_no}行", findings)
        out_lines.append(new_line)
    return "".join(out_lines)


def process_plain_text(
    input_path: Path,
    output_path: Optional[Path],
    engine: MaskingEngine,
    findings: List[Finding],
    stats: Dict[str, int],
) -> None:
    """处理文本/代码/SQL/JSON/YAML/配置文件/日志"""
    content, _ = _read_text_auto_encoding(input_path)
    out_content = process_plain_text_content(content, engine, findings, stats)
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(out_content, encoding="utf-8")


SUPPORTED_TEXT_EXTS = {
    ".txt", ".md", ".sql", ".py", ".java", ".js", ".ts", ".go", ".c", ".cpp", ".h",
    ".json", ".yaml", ".yml", ".xml", ".html", ".htm", ".ini", ".conf", ".cfg",
    ".env", ".properties", ".log", ".sh", ".bat", ".ps1",
}


def process_single_file(
    input_path: Path,
    output_path: Optional[Path],
    engine: MaskingEngine,
) -> Tuple[List[Finding], Dict[str, int]]:
    ext = input_path.suffix.lower()
    findings: List[Finding] = []
    stats: Dict[str, int] = {}

    if ext == ".xlsx":
        process_xlsx(input_path, output_path, engine, findings, stats)
    elif ext == ".docx":
        process_docx(input_path, output_path, engine, findings, stats)
    elif ext == ".pptx":
        process_pptx(input_path, output_path, engine, findings, stats)
    elif ext in (".csv", ".tsv"):
        process_csv_tsv(input_path, output_path, engine, findings, stats)
    elif ext in SUPPORTED_TEXT_EXTS or ext == "":
        process_plain_text(input_path, output_path, engine, findings, stats)
    else:
        raise ValueError(
            f"暂不支持直接二进制解析的文件类型: {ext}。"
            f"（若为 PDF/图片，请先用 AI 客户端自带文档解析/OCR 提取文本后送入本工具，或转换为 docx/xlsx/csv）"
        )
    return findings, stats


# ============================================================================
# 6. 模式三：证券提数 SQL / DDL 分级审计与多方言脱敏 SQL 生成器
# ============================================================================

SQL_FIELD_RULES: List[Tuple[str, str, Tuple[str, ...]]] = [
    ("PASSWORD_SECRET", "L4", ("password", "passwd", "pwd", "secret", "token", "api_key", "private_key", "trade_pwd", "密码", "口令", "密钥")),
    ("BANK_CARD", "L4", ("bank_card", "bank_acct", "card_no", "debit_card", "bank_account", "银行卡", "银行账号", "存管账号")),
    ("ID_CARD_CN", "L3", ("id_no", "id_card", "cert_no", "cert_id", "identity_no", "id_num", "zjbh", "身份证", "证件号")),
    ("FUND_ACCOUNT", "L3", ("fund_acct", "fund_account", "client_id", "cust_id", "cust_no", "zjzh", "khh", "资金账号", "客户号", "客户代码")),
    ("SHAREHOLDER_CODE", "L3", ("secu_acct", "stock_acct", "holder_code", "gddm", "gdzh", "shareholder", "股东代码", "股东账号", "证券账户")),
    ("PHONE_CN", "L3", ("mobile", "phone", "tel", "cellphone", "contact_phone", "sjhm", "lxdh", "手机", "联系电话", "电话")),
    ("CUSTOMER_NAME", "L3", ("cust_name", "client_name", "user_name", "real_name", "investor_name", "khxm", "客户姓名", "姓名", "投资者名称")),
    ("HOME_ADDRESS", "L3", ("address", "home_addr", "cust_addr", "cert_addr", "lxdz", "jtdz", "住址", "联系地址", "证件地址", "地址")),
    ("FINANCIAL_AMOUNT", "L3", ("total_asset", "market_val", "balance", "avail_amt", "position_val", "trade_amt", "zzc", "kyzj", "总资产", "持仓市值", "可用资金", "账户余额")),
    ("EMAIL", "L2", ("email", "e_mail", "mail", "dzyx", "邮箱")),
]


def classify_sql_identifier(col_name: str, comment: str = "") -> Optional[Tuple[str, str]]:
    text = f"{col_name} {comment}".lower()
    for cat, lvl, kws in SQL_FIELD_RULES:
        for kw in kws:
            if kw in text:
                return cat, lvl
    return None


def sql_mask_expr(col_expr: str, category: str, dialect: str) -> str:
    """根据数据库方言生成标准脱敏 SQL 表达式"""
    d = dialect.lower()
    if category == "PASSWORD_SECRET":
        return "'[禁止提取L4凭证字段]'"
    if category == "FINANCIAL_AMOUNT":
        return f"ROUND({col_expr}, -3)"  # 金额按千元级模糊化（可按业务改区间 CASE WHEN）

    if d == "oracle":
        templates = {
            "CUSTOMER_NAME": f"SUBSTR({col_expr}, 1, 1) || RPAD('*', GREATEST(LENGTH({col_expr}) - 1, 1), '*')",
            "ID_CARD_CN": f"SUBSTR({col_expr}, 1, 6) || '********' || SUBSTR({col_expr}, -4)",
            "PHONE_CN": f"SUBSTR({col_expr}, 1, 3) || '****' || SUBSTR({col_expr}, -4)",
            "BANK_CARD": f"SUBSTR({col_expr}, 1, 6) || '**********' || SUBSTR({col_expr}, -4)",
            "FUND_ACCOUNT": f"SUBSTR({col_expr}, 1, 2) || '******' || SUBSTR({col_expr}, -2)",
            "SHAREHOLDER_CODE": f"SUBSTR({col_expr}, 1, 2) || '******' || SUBSTR({col_expr}, -2)",
            "HOME_ADDRESS": f"SUBSTR({col_expr}, 1, 6) || '********'",
            "EMAIL": f"SUBSTR({col_expr}, 1, 1) || '***@' || SUBSTR({col_expr}, INSTR({col_expr}, '@') + 1)",
        }
    elif d == "postgresql":
        templates = {
            "CUSTOMER_NAME": f"LEFT({col_expr}, 1) || REPEAT('*', GREATEST(CHAR_LENGTH({col_expr}) - 1, 1))",
            "ID_CARD_CN": f"LEFT({col_expr}, 6) || '********' || RIGHT({col_expr}, 4)",
            "PHONE_CN": f"LEFT({col_expr}, 3) || '****' || RIGHT({col_expr}, 4)",
            "BANK_CARD": f"LEFT({col_expr}, 6) || '**********' || RIGHT({col_expr}, 4)",
            "FUND_ACCOUNT": f"LEFT({col_expr}, 2) || '******' || RIGHT({col_expr}, 2)",
            "SHAREHOLDER_CODE": f"LEFT({col_expr}, 2) || '******' || RIGHT({col_expr}, 2)",
            "HOME_ADDRESS": f"LEFT({col_expr}, 6) || '********'",
            "EMAIL": f"LEFT({col_expr}, 1) || '***@' || SPLIT_PART({col_expr}, '@', 2)",
        }
    elif d == "hive":
        templates = {
            "CUSTOMER_NAME": f"CONCAT(SUBSTR({col_expr}, 1, 1), '**')",
            "ID_CARD_CN": f"CONCAT(SUBSTR({col_expr}, 1, 6), '********', SUBSTR({col_expr}, -4))",
            "PHONE_CN": f"CONCAT(SUBSTR({col_expr}, 1, 3), '****', SUBSTR({col_expr}, -4))",
            "BANK_CARD": f"CONCAT(SUBSTR({col_expr}, 1, 6), '**********', SUBSTR({col_expr}, -4))",
            "FUND_ACCOUNT": f"CONCAT(SUBSTR({col_expr}, 1, 2), '******', SUBSTR({col_expr}, -2))",
            "SHAREHOLDER_CODE": f"CONCAT(SUBSTR({col_expr}, 1, 2), '******', SUBSTR({col_expr}, -2))",
            "HOME_ADDRESS": f"CONCAT(SUBSTR({col_expr}, 1, 6), '********')",
            "EMAIL": f"CONCAT(SUBSTR({col_expr}, 1, 1), '***@', SPLIT({col_expr}, '@')[1])",
        }
    else:  # mysql default
        templates = {
            "CUSTOMER_NAME": f"CONCAT(LEFT({col_expr}, 1), REPEAT('*', GREATEST(CHAR_LENGTH({col_expr}) - 1, 1)))",
            "ID_CARD_CN": f"CONCAT(LEFT({col_expr}, 6), '********', RIGHT({col_expr}, 4))",
            "PHONE_CN": f"CONCAT(LEFT({col_expr}, 3), '****', RIGHT({col_expr}, 4))",
            "BANK_CARD": f"CONCAT(LEFT({col_expr}, 6), '**********', RIGHT({col_expr}, 4))",
            "FUND_ACCOUNT": f"CONCAT(LEFT({col_expr}, 2), '******', RIGHT({col_expr}, 2))",
            "SHAREHOLDER_CODE": f"CONCAT(LEFT({col_expr}, 2), '******', RIGHT({col_expr}, 2))",
            "HOME_ADDRESS": f"CONCAT(LEFT({col_expr}, 6), '********')",
            "EMAIL": f"CONCAT(LEFT({col_expr}, 1), '***@', SUBSTRING_INDEX({col_expr}, '@', -1))",
        }
    return templates.get(category, col_expr)


def _split_top_level_commas(expr: str) -> List[str]:
    """按顶层逗号拆分 SQL 字段列表（忽略括号与单引号内的逗号）"""
    parts: List[str] = []
    buf: List[str] = []
    depth = 0
    in_quote = False
    for ch in expr:
        if ch == "'":
            in_quote = not in_quote
            buf.append(ch)
        elif not in_quote and ch == "(":
            depth += 1
            buf.append(ch)
        elif not in_quote and ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif not in_quote and depth == 0 and ch == ",":
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _tokenize_sql_keywords(sql_text: str) -> List[Tuple[str, int, int, int]]:
    """
    词法扫描 SQL，跳过单引号字符串、双引号标识符、-- 单行注释与 /* */ 块注释，
    返回所有词元/分隔符：(upper_token, start, end, paren_depth)。
    """
    tokens: List[Tuple[str, int, int, int]] = []
    n = len(sql_text)
    i = 0
    depth = 0
    while i < n:
        ch = sql_text[i]
        # 单行注释 --
        if ch == "-" and i + 1 < n and sql_text[i + 1] == "-":
            nl = sql_text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        # 块注释 /* ... */
        if ch == "/" and i + 1 < n and sql_text[i + 1] == "*":
            end_c = sql_text.find("*/", i + 2)
            i = n if end_c == -1 else end_c + 2
            continue
        # 单引号字符串
        if ch == "'":
            i += 1
            while i < n:
                if sql_text[i] == "'":
                    if i + 1 < n and sql_text[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        # 括号
        if ch == "(":
            tokens.append(("(", i, i + 1, depth))
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            tokens.append((")", i, i + 1, depth))
            i += 1
            continue
        if ch == ";":
            tokens.append((";", i, i + 1, depth))
            i += 1
            continue
        # 标识符/关键字
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (sql_text[j].isalnum() or sql_text[j] == "_"):
                j += 1
            tokens.append((sql_text[i:j].upper(), i, j, depth))
            i = j
            continue
        i += 1
    return tokens


def _find_sql_select_projections(sql_text: str) -> List[Tuple[int, int, int, int]]:
    """
    查找 SQL 中全部 SELECT 投影区间（兼容 CTE、UNION、子查询，完全忽略注释与字符串中的 SELECT），
    返回列表：[(select_kw_end, from_kw_start, from_kw_start, clause_end), ...]
    """
    tokens = _tokenize_sql_keywords(sql_text)
    results: List[Tuple[int, int, int, int]] = []
    num = len(tokens)

    for idx, (tok, t_start, t_end, t_depth) in enumerate(tokens):
        if tok != "SELECT":
            continue
        proj_start = t_end
        scan_i = idx + 1
        # 支持 SELECT DISTINCT / SELECT ALL
        if scan_i < num and tokens[scan_i][0] in ("DISTINCT", "ALL") and tokens[scan_i][3] == t_depth:
            proj_start = tokens[scan_i][2]
            scan_i += 1

        # 寻找同一括号层级的 FROM
        from_idx = -1
        for k in range(scan_i, num):
            k_tok, _, _, k_depth = tokens[k]
            if k_depth < t_depth:
                break
            if k_depth == t_depth:
                if k_tok == "FROM":
                    from_idx = k
                    break
                if k_tok in (";", "UNION", "INTERSECT", "EXCEPT"):
                    break
        if from_idx == -1:
            continue

        from_start = tokens[from_idx][1]
        # 寻找本查询块结束位置（用于检查 WHERE / LIMIT / GROUP BY）
        clause_end = len(sql_text)
        for k in range(from_idx + 1, num):
            k_tok, k_start, _, k_depth = tokens[k]
            if k_depth < t_depth:
                clause_end = k_start
                break
            if k_depth == t_depth and k_tok in (";", "UNION", "INTERSECT", "EXCEPT"):
                clause_end = k_start
                break
        results.append((proj_start, from_start, from_start, clause_end))
    return results


def audit_and_rewrite_sql(sql_text: str, dialect: str = "oracle") -> Dict[str, object]:
    """审计 SQL 文件中的 DDL 字段分类分级 与 SELECT 提数合规风险（支持 CTE/UNION/子查询与注释感知），并一键生成脱敏 SQL"""
    ddl_findings: List[Dict[str, str]] = []
    select_findings: List[Dict[str, str]] = []
    warnings: List[str] = []

    # 1. 审计 CREATE TABLE DDL 字段分级
    ddl_pattern = re.compile(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([`\"\[\]A-Za-z0-9_.]+)\s*\(([\s\S]*?)\)\s*(?:COMMENT|ENGINE|TABLESPACE|;)",
        re.IGNORECASE,
    )
    for m in ddl_pattern.finditer(sql_text):
        table_name = m.group(1).strip('`"[]')
        body = m.group(2)
        for line in body.splitlines():
            clean = line.strip().rstrip(",")
            if not clean or clean.startswith("--") or re.match(r"^(?:PRIMARY|UNIQUE|KEY|INDEX|CONSTRAINT|FOREIGN)\b", clean, re.IGNORECASE):
                continue
            col_m = re.match(r"^[`\"\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"\]]?\s+([A-Za-z0-9_(),\s]+)", clean)
            if not col_m:
                continue
            col_name = col_m.group(1)
            cmt_m = re.search(r"COMMENT\s+'([^']*)'|--\s*(.*)$", clean, re.IGNORECASE)
            comment = (cmt_m.group(1) or cmt_m.group(2) or "").strip() if cmt_m else ""
            classified = classify_sql_identifier(col_name, comment)
            if classified:
                cat, lvl = classified
                meta = CATEGORY_META[cat]
                ddl_findings.append({
                    "table": table_name,
                    "column": col_name,
                    "comment": comment,
                    "category": cat,
                    "category_name": meta["name"],
                    "level": lvl,
                    "advice": meta["advice"],
                })

    # 2. 基于词法扫描器审计并改写所有 SELECT 提数查询（兼容 CTE / UNION / 子查询，忽略注释）
    blocks = _find_sql_select_projections(sql_text)
    replacements: List[Tuple[int, int, str]] = []
    seen_warnings: Set[str] = set()

    def _add_warn(msg: str) -> None:
        if msg not in seen_warnings:
            seen_warnings.add(msg)
            warnings.append(msg)

    for proj_start, proj_end, from_start, clause_end in blocks:
        fields_block = sql_text[proj_start:proj_end]
        from_tail = sql_text[from_start:clause_end]

        # 去除注释后再检查 SELECT *
        fields_no_cmt = re.sub(r"--[^\n]*|/\*[\s\S]*?\*/", "", fields_block)
        if re.search(r"(?:^|[,\s.])\*", fields_no_cmt):
            _add_warn("🔴 检测到 `SELECT *` 全字段提取，违反“最小必要”原则，请明确列出业务必需字段。")

        tail_no_cmt = re.sub(r"--[^\n]*|/\*[\s\S]*?\*/", "", from_tail)
        if not re.search(r"\bWHERE\b", tail_no_cmt, re.IGNORECASE):
            _add_warn("🟠 提数查询缺少 `WHERE` 范围过滤条件，存在全量拖库风险，请补充时间/营业部/业务范围约束。")

        if not re.search(r"\b(?:LIMIT|ROWNUM|FETCH\s+FIRST|TOP|GROUP\s+BY)\b", tail_no_cmt, re.IGNORECASE):
            _add_warn("🟡 提数查询未包含行数限制（LIMIT/ROWNUM）或聚合（GROUP BY），建议核验导出量级。")

        items = _split_top_level_commas(fields_block)
        rewritten_items: List[str] = []

        for item in items:
            inline_cmt = ""
            code_part = item
            if "--" in item:
                code_part, inline_cmt = item.split("--", 1)
                code_part = code_part.strip()
                inline_cmt = inline_cmt.strip()
            if not code_part:
                continue

            already_masked = bool(re.search(
                r"\b(?:SUBSTR|SUBSTRING|CONCAT|MASK|MD5|SHA1|SHA2|REGEXP_REPLACE|REPLACE|LEFT|RIGHT)\s*\(",
                code_part,
                re.IGNORECASE,
            ))

            alias_m = re.match(r"^([\s\S]+?)\s+(?:AS\s+)?([`\"\[\]\u4e00-\u9fa5A-Za-z0-9_]+)$", code_part, re.IGNORECASE)
            if alias_m and not re.match(r"^(?:CASE|END)$", alias_m.group(2), re.IGNORECASE):
                expr_core = alias_m.group(1).strip()
                alias_name = alias_m.group(2).strip()
            else:
                expr_core = code_part.strip()
                alias_name = expr_core.split(".")[-1].strip('`"[]')

            col_simple = expr_core.split(".")[-1].strip('`"[]')
            classified = classify_sql_identifier(f"{col_simple} {alias_name}", inline_cmt)

            if classified and not already_masked and expr_core != "*":
                cat, lvl = classified
                meta = CATEGORY_META[cat]
                masked_expr = sql_mask_expr(expr_core, cat, dialect)
                select_findings.append({
                    "expression": expr_core,
                    "alias": alias_name,
                    "category": cat,
                    "category_name": meta["name"],
                    "level": lvl,
                    "rewritten": f"{masked_expr} AS {alias_name}",
                })
                if cat == "PASSWORD_SECRET":
                    rewritten_items.append(f"    -- [已拦截移除 L4高危凭证字段]: {expr_core}\n    {masked_expr} AS {alias_name}")
                else:
                    rewritten_items.append(f"    {masked_expr} AS {alias_name}  -- [{lvl}已自动脱敏: {meta['name']}]")
            else:
                suffix = f"  -- {inline_cmt}" if inline_cmt else ""
                rewritten_items.append(f"    {code_part}{suffix}")

        replacements.append((proj_start, proj_end, "\n" + ",\n".join(rewritten_items) + "\n"))

    # 倒序回写所有 SELECT 投影区间，避免偏移冲突
    rewritten_sql = sql_text
    for r_start, r_end, r_text in reversed(replacements):
        rewritten_sql = rewritten_sql[:r_start] + r_text + rewritten_sql[r_end:]

    max_lvl = "L1"
    for item in ddl_findings + select_findings:
        if LEVEL_ORDER[item["level"]] > LEVEL_ORDER[max_lvl]:
            max_lvl = item["level"]

    return {
        "dialect": dialect,
        "max_level": max_lvl,
        "warnings": warnings,
        "ddl_findings": ddl_findings,
        "select_findings": select_findings,
        "rewritten_sql": rewritten_sql,
    }


# ============================================================================
# 7. 本地仿真映射还原（仅限用户本地使用）
# ============================================================================

def restore_file_with_mapping(input_path: Path, mapping_path: Path, output_path: Path) -> int:
    """使用本地映射 JSON 将 AI 投喂后的仿真代号精准还原"""
    mapping_data = json.loads(mapping_path.read_text(encoding="utf-8"))
    reverse_map: Dict[str, str] = mapping_data.get("reverse_map", {})
    if not reverse_map:
        return 0

    # 按仿真词长度倒序排列，防止子串误替换
    sorted_pairs = sorted(reverse_map.items(), key=lambda kv: -len(kv[0]))
    replaced_count = 0

    ext = input_path.suffix.lower()
    if ext in (".xlsx", ".docx", ".pptx"):
        # 对 Office XML 中的文本节点直接执行还原替换
        with zipfile.ZipFile(input_path, "r") as zin:
            modified: Dict[str, bytes] = {}
            for item in zin.infolist():
                if not item.filename.endswith(".xml"):
                    continue
                if not (
                    item.filename.startswith("xl/worksheets/sheet")
                    or item.filename == "xl/sharedStrings.xml"
                    or item.filename.startswith("word/")
                    or item.filename.startswith("ppt/slides/")
                ):
                    continue
                orig_bytes = zin.read(item.filename)
                try:
                    root = ET.fromstring(orig_bytes)
                except ET.ParseError:
                    continue
                part_changed = False
                for elem in root.iter():
                    if elem.text:
                        txt = elem.text
                        for sim_k, orig_v in sorted_pairs:
                            if sim_k in txt:
                                cnt = txt.count(sim_k)
                                txt = txt.replace(sim_k, orig_v)
                                replaced_count += cnt
                                part_changed = True
                        elem.text = txt
                if part_changed:
                    modified[item.filename] = _serialize_ooxml(root, orig_bytes)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
                for item in zin.infolist():
                    zout.writestr(item, modified.get(item.filename, zin.read(item.filename)))
    else:
        content, _ = _read_text_auto_encoding(input_path)
        for sim_k, orig_v in sorted_pairs:
            if sim_k in content:
                replaced_count += content.count(sim_k)
                content = content.replace(sim_k, orig_v)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        enc = "utf-8-sig" if ext in (".csv", ".tsv") else "utf-8"
        output_path.write_text(content, encoding=enc)
    return replaced_count


# ============================================================================
# 8. 标准化 Markdown 核验报告生成
# ============================================================================

def render_markdown_report(
    input_path: Path,
    output_path: Optional[Path],
    mode: str,
    findings: List[Finding],
    stats: Dict[str, int],
    elapsed_ms: float,
    mapping_path: Optional[Path] = None,
) -> str:
    lvl_counts = {"L4": 0, "L3": 0, "L2": 0, "L1": 0}
    cat_counts: Dict[str, int] = {}
    for f in findings:
        lvl_counts[f.level] = lvl_counts.get(f.level, 0) + 1
        cat_counts[f.category_name] = cat_counts.get(f.category_name, 0) + 1

    if lvl_counts["L4"] > 0:
        verdict = "🔴 高危阻断（含 L4 极高敏感凭证/银行卡，必须彻底脱敏后方可流转）"
    elif lvl_counts["L3"] > 0:
        verdict = "🟠 中高风险（含 L3 客户金融隐私数据，建议外发前脱敏或 AI 投喂仿真替换）"
    elif lvl_counts["L2"] > 0:
        verdict = "🟡 低中风险（含 L2 内部网络/邮箱等敏感信息，按受众最小必要脱敏）"
    else:
        verdict = "🟢 未检出结构化高敏字段（建议结合 AI 模型完成隐性语义复核后放行）"

    mode_label = {
        "strict": "外发严控模式（高安全掩码）",
        "simulate": "AI 投喂仿真模式（一致性保形替换）",
        "audit": "仅安检扫描模式（未修改原文件）",
    }.get(mode, mode)

    lines: List[str] = [
        "# 数安脱敏宝 · 数据安全风险核验报告",
        "",
        f"> **扫描文件**：`{input_path.name}`  ",
        f"> **执行模式**：{mode_label}  ",
        f"> **安检结论**：**{verdict}**  ",
        f"> **命中统计**：共检出 **{len(findings)}** 处敏感项（🔴 L4: `{lvl_counts['L4']}` | 🟠 L3: `{lvl_counts['L3']}` | 🟡 L2: `{lvl_counts['L2']}`）  ",
        f"> **引擎耗时**：`{elapsed_ms:.1f} ms`（100% 本地确定性引擎，零外部联网）",
        "",
    ]

    if output_path is not None:
        lines.append(f"- **脱敏成品路径**：`{output_path}`")
    if mapping_path is not None:
        lines.append(f"- **本地还原映射**：`{mapping_path}`（⚠️ **严禁外发或上传第三方，用完即删！**）")
    if stats.get("preserved_formulas", 0) > 0:
        lines.append(f"- **格式无损保障**：已完整保护 **{stats['preserved_formulas']}** 个 Excel 公式单元格与全部表格样式。")
    if stats.get("scrubbed_shared_strings", 0) > 0:
        lines.append(f"- **底层残留清理**：已深度清空 `xl/sharedStrings.xml` 中 **{stats['scrubbed_shared_strings']}** 条已脱敏明文缓存，杜绝解压还原泄露。")
    if stats.get("cleared_formula_caches", 0) > 0:
        lines.append(f"- **公式缓存清理**：已清除 **{stats['cleared_formula_caches']}** 个含敏公式缓存值并开启打开自动重算（`fullCalcOnLoad`）。")
    if stats.get("scrubbed_metadata_files", 0) > 0:
        lines.append(f"- **文档元数据清理**：已清理 **{stats['scrubbed_metadata_files']}** 个 Office 文档属性文件（作者/修改者/公司信息）。")
    if stats.get("files_processed", 0) > 0:
        lines.append(f"- **批量处理统计**：本次共批量处理 **{stats['files_processed']}** 个文件（跨文件共享一致实体映射）。")
    if stats.get("files_scanned", 0) > 0:
        lines.append(f"- **批量扫描统计**：本次共扫描 **{stats['files_scanned']}** 个文件。")
    if stats.get("flagged_amount_cells", 0) > 0:
        lines.append(
            f"- **金额列合规提示**：检测到 **{stats['flagged_amount_cells']}** 个 L3 敏感资产/持仓金额单元格（默认保留以保护 Excel 求和公式，如需区间化脱敏可追加 `--mask-amounts`）。"
        )

    lines.extend(["", "## 一、 敏感类别汇总", "", "| 敏感数据类型 | 命中数量 |", "| :--- | :---: |"])
    if cat_counts:
        for k, v in sorted(cat_counts.items(), key=lambda kv: -kv[1]):
            lines.append(f"| {k} | {v} |")
    else:
        lines.append("| 无结构化命中 | 0 |")

    lines.extend([
        "",
        "## 二、 逐项定位与脱敏核验清单",
        "",
        "> 为防止二次明文泄露，下表“原值安全预览”列对 L3/L4 原始敏感值自动进行局部遮蔽展示。",
        "",
        "| # | 定位 | 敏感类型 | 分级 | 检测方式 | 原值安全预览 | 脱敏后效果 | 合规依据 |",
        "| :---: | :--- | :--- | :---: | :--- | :--- | :--- | :--- |",
    ])

    max_rows = 120
    for idx, f in enumerate(findings[:max_rows], start=1):
        lines.append(
            f"| {idx} | `{f.location}` | {f.category_name} | **{f.level}** | {f.method} | "
            f"`{f.safe_preview}` | `{f.masked_value}` | {f.basis} |"
        )
    if len(findings) > max_rows:
        lines.append(f"\n*（共 {len(findings)} 处，报告仅展示前 {max_rows} 条，完整清单请查看同目录 JSON 文件）*")

    lines.extend([
        "",
        "## 三、 放行前最后核对（第二核语义建议）",
        "1. 核对正文或备注中是否存在**未带标签的特定客户/并购标的/未公开研报观点**等隐性敏感描述；",
        "2. 核对是否存在“营业部 + 精确出生日期 + 精确资产”等**组合重识别风险**；",
        "3. 如为 Excel 表格，打开脱敏成品核对公式与透视表展示无异常后即可放心使用。",
        "",
    ])
    return "\n".join(lines)


def render_sql_audit_report(input_path: Path, result: Dict[str, object], rewritten_path: Optional[Path]) -> str:
    ddl_findings: List[Dict[str, str]] = result["ddl_findings"]  # type: ignore
    select_findings: List[Dict[str, str]] = result["select_findings"]  # type: ignore
    warnings: List[str] = result["warnings"]  # type: ignore
    max_lvl = result["max_level"]

    lines = [
        "# 数安脱敏宝 · 提数 SQL / DDL 合规审计与脱敏报告",
        "",
        f"> **审计文件**：`{input_path.name}`  ",
        f"> **目标数据库方言**：`{result['dialect']}`  ",
        f"> **最高涉敏级别**：**{max_lvl}**  ",
        f"> **识别结果**：DDL 敏感字段 `{len(ddl_findings)}` 个 | SELECT 未脱敏高敏列 `{len(select_findings)}` 个 | 风险预警 `{len(warnings)}` 条",
        "",
    ]
    if rewritten_path:
        lines.append(f"- **已生成可执行脱敏 SQL**：`{rewritten_path}`")
        lines.append("")

    if warnings:
        lines.append("## 一、 最小必要原则风险预警")
        lines.append("")
        for w in warnings:
            lines.append(f"- {w}")
        lines.append("")

    if ddl_findings:
        lines.extend([
            "## 二、 DDL 表字段自动分类分级清单（对齐 JR/T 0158）",
            "",
            "| 表名 | 字段名 | 字段注释 | 敏感分类 | 安全分级 | 合规保护建议 |",
            "| :--- | :--- | :--- | :--- | :---: | :--- |",
        ])
        for item in ddl_findings:
            lines.append(
                f"| `{item['table']}` | `{item['column']}` | {item['comment'] or '-'} | "
                f"{item['category_name']} | **{item['level']}** | {item['advice']} |"
            )
        lines.append("")

    if select_findings:
        lines.extend([
            "## 三、 SELECT 提数未脱敏字段与自动改写对照",
            "",
            "| 原提取表达式 | 敏感分类 | 分级 | 自动生成脱敏表达式 |",
            "| :--- | :--- | :---: | :--- |",
        ])
        for item in select_findings:
            lines.append(
                f"| `{item['expression']}` | {item['category_name']} | **{item['level']}** | `{item['rewritten']}` |"
            )
        lines.append("")

    lines.extend([
        "## 四、 一键可执行脱敏 SQL",
        "",
        "```sql",
        str(result["rewritten_sql"]).strip(),
        "```",
        "",
    ])
    return "\n".join(lines)


# ============================================================================
# 9. 目录批处理与 CI 退出码辅助函数
# ============================================================================

SUPPORTED_ALL_EXTS = SUPPORTED_TEXT_EXTS | {".xlsx", ".docx", ".pptx", ".csv", ".tsv"}
SKIP_DIR_NAMES = {".git", "__pycache__", "node_modules", ".venv", "venv", "shuan_output"}
SKIP_FILE_MARKERS = ("_已脱敏_", "_安全核验报告", "_安全核验清单", "_本地还原映射_严禁外发", "_SQL合规审计报告")


def _collect_batch_files(root_dir: Path, recursive: bool, sql_only: bool = False) -> List[Path]:
    """收集目录下所有支持的文件（自动跳过隐藏目录、产物目录与历史脱敏产物）"""
    collected: List[Path] = []
    iterator = root_dir.rglob("*") if recursive else root_dir.glob("*")
    for p in sorted(iterator):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root_dir).parts
        if any(part.startswith(".") or part in SKIP_DIR_NAMES for part in rel_parts[:-1]):
            continue
        if p.name.startswith(".") or any(marker in p.name for marker in SKIP_FILE_MARKERS):
            continue
        ext = p.suffix.lower()
        if sql_only:
            if ext == ".sql":
                collected.append(p)
        elif ext in SUPPORTED_ALL_EXTS:
            collected.append(p)
    return collected


def _should_fail_by_level(findings: Sequence[Finding], fail_on: Optional[str]) -> bool:
    if not fail_on:
        return False
    threshold = LEVEL_ORDER[fail_on]
    return any(LEVEL_ORDER.get(f.level, 1) >= threshold for f in findings)


def _should_fail_sql_level(max_level: str, fail_on: Optional[str]) -> bool:
    if not fail_on:
        return False
    return LEVEL_ORDER.get(max_level, 1) >= LEVEL_ORDER[fail_on]


def _add_common_rule_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", help="自定义规则 JSON 配置文件路径（internal_domains/custom_words/custom_regexes/whitelist_words）")
    p.add_argument("--internal-domain", action="append", default=[], help="追加自定义内网域名（可多次传入或逗号分隔，如 mycorp.com）")
    p.add_argument("--extra-words", action="append", default=[], help="追加自定义敏感词（可多次传入或逗号分隔）")
    p.add_argument("--keep-metadata", action="store_true", help="保留 Office 文档 docProps 作者/公司元数据（默认自动清理）")
    p.add_argument("--fail-on", choices=["L1", "L2", "L3", "L4"], help="CI/预提交门禁：当检出不低于指定级别的风险时返回退出码 3")


# ============================================================================
# 10. CLI 入口
# ============================================================================

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shuan_guard.py",
        description="数安脱敏宝 —— 确定性敏感数据检测、格式无损脱敏与提数 SQL 审计引擎（纯标准库，零依赖）",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="仅扫描文件/目录/标准输入敏感数据，输出核验清单（不修改原文件）")
    p_scan.add_argument("input", help="待扫描文件路径、目录路径，或 '-' 从标准输入读取")
    p_scan.add_argument("--report", help="Markdown 核验报告输出路径（可选）")
    p_scan.add_argument("--json", dest="json_out", help="结构化 JSON 输出路径（可选）")
    p_scan.add_argument("--mask-amounts", action="store_true", help="同时标记/统计敏感资产金额列")
    p_scan.add_argument("-r", "--recursive", action="store_true", help="输入为目录时递归扫描子目录")
    _add_common_rule_args(p_scan)

    # mask
    p_mask = sub.add_parser("mask", help="格式无损脱敏（支持文件/目录/标准输入，strict 外发严控 / simulate AI投喂仿真）")
    p_mask.add_argument("input", help="待脱敏文件路径、目录路径，或 '-' 从标准输入读取（脱敏结果输出到 stdout）")
    p_mask.add_argument("--mode", choices=["strict", "simulate"], default="strict", help="脱敏模式（默认 strict）")
    p_mask.add_argument("--output-dir", default="", help="输出目录（默认与输入同级下的 shuan_output/）")
    p_mask.add_argument("--mask-amounts", action="store_true", help="将敏感金额列转换为区间化标签")
    p_mask.add_argument("--save-mapping", action="store_true", help="simulate 模式下保存本地还原映射 JSON（严禁外发）")
    p_mask.add_argument("-r", "--recursive", action="store_true", help="输入为目录时递归处理子目录（全目录共享一致仿真映射）")
    p_mask.add_argument("--report", help="当输入为 '-' (stdin) 时，可将 Markdown 核验报告另存到指定路径")
    _add_common_rule_args(p_mask)

    # restore
    p_res = sub.add_parser("restore", help="使用本地映射文件将 AI 仿真结果还原（仅限本地）")
    p_res.add_argument("input", help="含仿真代号的文件路径")
    p_res.add_argument("--mapping", required=True, help="本地还原映射 JSON 路径")
    p_res.add_argument("--output", required=True, help="还原后文件输出路径")

    # sql-audit
    p_sql = sub.add_parser("sql-audit", help="提数 SQL / DDL 分级审计并一键生成脱敏 SQL（支持单文件/目录/stdin）")
    p_sql.add_argument("input", help="待审计 .sql 文件路径、目录路径，或 '-' 从标准输入读取")
    p_sql.add_argument("--dialect", choices=["oracle", "mysql", "postgresql", "hive"], default="oracle", help="目标数据库方言")
    p_sql.add_argument("--output-dir", default="", help="输出目录（默认与输入文件同级下的 shuan_output/）")
    p_sql.add_argument("-r", "--recursive", action="store_true", help="输入为目录时递归审计子目录")
    p_sql.add_argument("--fail-on", choices=["L1", "L2", "L3", "L4"], help="CI 门禁：当最高涉敏级别 >= 指定级别时返回退出码 3")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    t0 = time.perf_counter()

    if args.command == "scan":
        rule_cfg = RuleConfig.from_args(
            config_path=args.config,
            internal_domains=args.internal_domain,
            extra_words=args.extra_words,
            scrub_metadata=not args.keep_metadata,
        )
        engine = MaskingEngine(mode="audit", mask_amounts=args.mask_amounts, rule_config=rule_cfg)

        if args.input == "-":
            stdin_text = sys.stdin.read()
            findings: List[Finding] = []
            stats: Dict[str, int] = {}
            process_plain_text_content(stdin_text, engine, findings, stats)
            elapsed_ms = (time.perf_counter() - t0) * 1000
            virtual_path = Path("<stdin>")
            md = render_markdown_report(virtual_path, None, "audit", findings, stats, elapsed_ms)
            if args.report:
                rp = Path(args.report)
                rp.parent.mkdir(parents=True, exist_ok=True)
                rp.write_text(md, encoding="utf-8")
            if args.json_out:
                jp = Path(args.json_out)
                jp.parent.mkdir(parents=True, exist_ok=True)
                jp.write_text(
                    json.dumps(
                        {
                            "file": "<stdin>",
                            "mode": "audit",
                            "elapsed_ms": round(elapsed_ms, 2),
                            "total_findings": len(findings),
                            "stats": stats,
                            "findings": [asdict(f) for f in findings],
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                    encoding="utf-8",
                )
            print(md)
            return 3 if _should_fail_by_level(findings, args.fail_on) else 0

        in_path = Path(args.input).resolve()
        if not in_path.exists():
            print(f"[ERROR] 路径不存在: {in_path}", file=sys.stderr)
            return 2

        if in_path.is_dir():
            files = _collect_batch_files(in_path, recursive=args.recursive)
            all_findings: List[Finding] = []
            all_stats: Dict[str, int] = {"files_scanned": len(files)}
            for fp in files:
                rel = fp.relative_to(in_path).as_posix()
                f_list, f_stats = process_single_file(fp, None, engine)
                for item in f_list:
                    item.location = f"{rel} :: {item.location}"
                all_findings.extend(f_list)
                for k, v in f_stats.items():
                    all_stats[k] = all_stats.get(k, 0) + v
            elapsed_ms = (time.perf_counter() - t0) * 1000
            md = render_markdown_report(in_path, None, "audit", all_findings, all_stats, elapsed_ms)
            if args.report:
                rp = Path(args.report)
                rp.parent.mkdir(parents=True, exist_ok=True)
                rp.write_text(md, encoding="utf-8")
            if args.json_out:
                jp = Path(args.json_out)
                jp.parent.mkdir(parents=True, exist_ok=True)
                jp.write_text(
                    json.dumps(
                        {
                            "directory": str(in_path),
                            "files_scanned": len(files),
                            "mode": "audit",
                            "elapsed_ms": round(elapsed_ms, 2),
                            "total_findings": len(all_findings),
                            "stats": all_stats,
                            "findings": [asdict(f) for f in all_findings],
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                    encoding="utf-8",
                )
            print(md)
            return 3 if _should_fail_by_level(all_findings, args.fail_on) else 0

        findings, stats = process_single_file(in_path, None, engine)
        elapsed_ms = (time.perf_counter() - t0) * 1000
        md = render_markdown_report(in_path, None, "audit", findings, stats, elapsed_ms)

        if args.report:
            rp = Path(args.report)
            rp.parent.mkdir(parents=True, exist_ok=True)
            rp.write_text(md, encoding="utf-8")
        if args.json_out:
            jp = Path(args.json_out)
            jp.parent.mkdir(parents=True, exist_ok=True)
            jp.write_text(
                json.dumps(
                    {
                        "file": str(in_path),
                        "mode": "audit",
                        "elapsed_ms": round(elapsed_ms, 2),
                        "total_findings": len(findings),
                        "stats": stats,
                        "findings": [asdict(f) for f in findings],
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
        print(md)
        return 3 if _should_fail_by_level(findings, args.fail_on) else 0

    if args.command == "mask":
        rule_cfg = RuleConfig.from_args(
            config_path=args.config,
            internal_domains=args.internal_domain,
            extra_words=args.extra_words,
            scrub_metadata=not args.keep_metadata,
        )
        engine = MaskingEngine(mode=args.mode, mask_amounts=args.mask_amounts, rule_config=rule_cfg)

        if args.input == "-":
            stdin_text = sys.stdin.read()
            findings = []
            stats = {}
            masked_text = process_plain_text_content(stdin_text, engine, findings, stats)
            elapsed_ms = (time.perf_counter() - t0) * 1000
            if args.report:
                md = render_markdown_report(Path("<stdin>"), None, args.mode, findings, stats, elapsed_ms)
                rp = Path(args.report)
                rp.parent.mkdir(parents=True, exist_ok=True)
                rp.write_text(md, encoding="utf-8")
            sys.stdout.write(masked_text)
            return 3 if _should_fail_by_level(findings, args.fail_on) else 0

        in_path = Path(args.input).resolve()
        if not in_path.exists():
            print(f"[ERROR] 路径不存在: {in_path}", file=sys.stderr)
            return 2

        suffix_tag = "外发版" if args.mode == "strict" else "AI仿真版"

        if in_path.is_dir():
            out_dir = Path(args.output_dir).resolve() if args.output_dir else (in_path / "shuan_output")
            out_dir.mkdir(parents=True, exist_ok=True)
            files = _collect_batch_files(in_path, recursive=args.recursive)
            all_findings = []
            all_stats: Dict[str, int] = {"files_processed": len(files)}

            for fp in files:
                rel = fp.relative_to(in_path)
                out_file = out_dir / rel.parent / f"{fp.stem}_已脱敏_{suffix_tag}{fp.suffix}"
                f_list, f_stats = process_single_file(fp, out_file, engine)
                for item in f_list:
                    item.location = f"{rel.as_posix()} :: {item.location}"
                all_findings.extend(f_list)
                for k, v in f_stats.items():
                    all_stats[k] = all_stats.get(k, 0) + v

            elapsed_ms = (time.perf_counter() - t0) * 1000
            mapping_file: Optional[Path] = None
            if args.mode == "simulate" and args.save_mapping and engine.reverse_map:
                mapping_file = out_dir / f"{in_path.name}_批量_本地还原映射_严禁外发.json"
                mapping_file.write_text(
                    json.dumps(
                        {
                            "warning": "本文件包含原始敏感数据还原映射，严禁上传、外发或投喂给第三方！使用完毕后请立即删除。",
                            "source_directory": in_path.name,
                            "files_count": len(files),
                            "created_at": datetime.datetime.now().isoformat(timespec="seconds"),
                            "reverse_map": engine.reverse_map,
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                    encoding="utf-8",
                )

            report_file = out_dir / f"{in_path.name}_批量_安全核验报告.md"
            json_file = out_dir / f"{in_path.name}_批量_安全核验清单.json"
            md = render_markdown_report(in_path, out_dir, args.mode, all_findings, all_stats, elapsed_ms, mapping_file)
            report_file.write_text(md, encoding="utf-8")
            json_file.write_text(
                json.dumps(
                    {
                        "source_directory": str(in_path),
                        "output_directory": str(out_dir),
                        "files_processed": len(files),
                        "mode": args.mode,
                        "elapsed_ms": round(elapsed_ms, 2),
                        "total_findings": len(all_findings),
                        "stats": all_stats,
                        "findings": [asdict(f) for f in all_findings],
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
            print(md)
            return 3 if _should_fail_by_level(all_findings, args.fail_on) else 0

        out_dir = Path(args.output_dir).resolve() if args.output_dir else (in_path.parent / "shuan_output")
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = out_dir / f"{in_path.stem}_已脱敏_{suffix_tag}{in_path.suffix}"
        report_file = out_dir / f"{in_path.stem}_安全核验报告.md"
        json_file = out_dir / f"{in_path.stem}_安全核验清单.json"

        findings, stats = process_single_file(in_path, out_file, engine)
        elapsed_ms = (time.perf_counter() - t0) * 1000

        mapping_file = None
        if args.mode == "simulate" and args.save_mapping and engine.reverse_map:
            mapping_file = out_dir / f"{in_path.stem}_本地还原映射_严禁外发.json"
            mapping_file.write_text(
                json.dumps(
                    {
                        "warning": "本文件包含原始敏感数据还原映射，严禁上传、外发或投喂给第三方！使用完毕后请立即删除。",
                        "source_file": in_path.name,
                        "created_at": datetime.datetime.now().isoformat(timespec="seconds"),
                        "reverse_map": engine.reverse_map,
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )

        md = render_markdown_report(in_path, out_file, args.mode, findings, stats, elapsed_ms, mapping_file)
        report_file.write_text(md, encoding="utf-8")
        json_file.write_text(
            json.dumps(
                {
                    "source_file": str(in_path),
                    "output_file": str(out_file),
                    "mode": args.mode,
                    "elapsed_ms": round(elapsed_ms, 2),
                    "total_findings": len(findings),
                    "stats": stats,
                    "findings": [asdict(f) for f in findings],
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        print(md)
        return 3 if _should_fail_by_level(findings, args.fail_on) else 0

    if args.command == "restore":
        in_path = Path(args.input).resolve()
        map_path = Path(args.mapping).resolve()
        out_path = Path(args.output).resolve()
        if not in_path.exists() or not map_path.exists():
            print("[ERROR] 输入文件或映射文件不存在", file=sys.stderr)
            return 2
        count = restore_file_with_mapping(in_path, map_path, out_path)
        print(f"✅ 本地还原完成：共还原 {count} 处仿真标识 -> {out_path}")
        print("⚠️ 安全提醒：请确认业务完成后及时删除本地还原映射文件！")
        return 0

    if args.command == "sql-audit":
        if args.input == "-":
            sql_text = sys.stdin.read()
            result = audit_and_rewrite_sql(sql_text, dialect=args.dialect)
            md = render_sql_audit_report(Path("<stdin>.sql"), result, None)
            print(md)
            return 3 if _should_fail_sql_level(str(result["max_level"]), args.fail_on) else 0

        in_path = Path(args.input).resolve()
        if not in_path.exists():
            print(f"[ERROR] SQL 路径不存在: {in_path}", file=sys.stderr)
            return 2

        if in_path.is_dir():
            out_dir = Path(args.output_dir).resolve() if args.output_dir else (in_path / "shuan_output")
            out_dir.mkdir(parents=True, exist_ok=True)
            sql_files = _collect_batch_files(in_path, recursive=args.recursive, sql_only=True)
            worst_lvl = "L1"
            for fp in sql_files:
                rel = fp.relative_to(in_path)
                sql_text, _ = _read_text_auto_encoding(fp)
                result = audit_and_rewrite_sql(sql_text, dialect=args.dialect)
                if LEVEL_ORDER[str(result["max_level"])] > LEVEL_ORDER[worst_lvl]:
                    worst_lvl = str(result["max_level"])
                target_dir = out_dir / rel.parent
                target_dir.mkdir(parents=True, exist_ok=True)
                rewritten_file = target_dir / f"{fp.stem}_已脱敏_{args.dialect}.sql"
                rewritten_file.write_text(str(result["rewritten_sql"]), encoding="utf-8")
                report_file = target_dir / f"{fp.stem}_SQL合规审计报告.md"
                md = render_sql_audit_report(fp, result, rewritten_file)
                report_file.write_text(md, encoding="utf-8")
                print(md)
            return 3 if _should_fail_sql_level(worst_lvl, args.fail_on) else 0

        out_dir = Path(args.output_dir).resolve() if args.output_dir else (in_path.parent / "shuan_output")
        out_dir.mkdir(parents=True, exist_ok=True)
        sql_text, _ = _read_text_auto_encoding(in_path)
        result = audit_and_rewrite_sql(sql_text, dialect=args.dialect)

        rewritten_file = out_dir / f"{in_path.stem}_已脱敏_{args.dialect}.sql"
        rewritten_file.write_text(str(result["rewritten_sql"]), encoding="utf-8")
        report_file = out_dir / f"{in_path.stem}_SQL合规审计报告.md"
        md = render_sql_audit_report(in_path, result, rewritten_file)
        report_file.write_text(md, encoding="utf-8")
        print(md)
        return 3 if _should_fail_sql_level(str(result["max_level"]), args.fail_on) else 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
