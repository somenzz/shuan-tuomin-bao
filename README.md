# 数安脱敏宝（ShuAn TuoMin Bao）

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](scripts/shuan_guard.py)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-brightgreen.svg)](scripts/shuan_guard.py)
[![Agent Skill](https://img.shields.io/badge/Agent%20Skill-SKILL.md-purple.svg)](SKILL.md)

**面向文档、表格、代码与 SQL 外发及 AI 投喂场景的一键敏感数据安检与无损脱敏 Agent Skill + 零依赖 Python CLI 工具。**

基于《证券期货业数据分类分级指引》（JR/T 0158-2018）与《金融数据安全 数据安全分级指南》（JR/T 0197-2020），采用 **「确定性本地 Python 引擎（零幻觉、不破坏格式） + AI 模型语义增强（查隐性风险、给合规建议）」** 双核架构。

---

## 核心特性

- **100% 纯 Python 标准库、零第三方依赖、零外部联网**：静态安全审计已验证无任何网络模块（`urllib`/`socket`/`requests`）或危险执行函数（`eval`/`exec`/`subprocess`）调用。
- **格式无损脱敏 + 底层深度防残留（OOXML 级精准操作）**：
  - **Excel (`.xlsx`)**：完整保留底色、字体、边框、列宽、多 Sheet 结构及 `SUM` 等公式；支持跨 Sheet 实体联动传播与单元格批注脱敏；**深度清理 `xl/sharedStrings.xml` 中已脱敏明文与含敏公式缓存 `<v>`（自动开启 `fullCalcOnLoad`）**，杜绝解压 `.xlsx` 还原原始敏感信息。
  - **Word (`.docx`) / PPT (`.pptx`)**：段落级跨 XML Run（`<w:t>` / `<a:t>`）无损回写，支持正文、页眉页脚、批注、脚注/尾注以及 **PPT/Word 表格列头上下文感知**；默认清理 `docProps` 作者/公司元数据（可通过 `--keep-metadata` 保留）。
  - **CSV / TSV / TXT / MD / SQL / 代码 / 日志 / 配置文件**：自动探测编码（UTF-8 / GB18030 / GBK），精准拦截多行 PEM 私钥、硬编码密钥、JDBC 密码、内网 IP/域名与明文客户日志。
- **高精度确定性检测与自定义扩展**：
  - 身份证号：省份码 + 合法出生日期 + **GB 11643-1999 Mod-11 校验位**。
  - 银行卡号：常见 BIN 前缀 + **Luhn Mod-10 校验算法**。
  - 自定义规则：支持 `--config rules.json`、`--internal-domain`、`--extra-words` 与白名单配置，零代码适配任意企业内网域名或专属项目代号。
- **批量目录一致性 + `stdin` 管道 + CI 门禁**：
  - 支持传入整个目录（`--recursive`），全目录共享一致的实体仿真映射。
  - 支持 `-` 从标准输入读写，便于脚本管道与 AI Agent 直接调用。
  - 支持 `--fail-on L3|L4` 返回退出码 `3`，可直接嵌入 Git `pre-commit` 或 GitHub Actions CI 阻断敏感信息泄露。
- **四大实用模式**：
  1. **外发严控模式 (`strict`)**：高安全星号掩码（如 `张**`、`320501********1035`、`138****5678`），自动输出成品文件与《数据安全风险核验报告》（L3/L4 原值自动局部遮蔽，绝不二次泄露）。
  2. **AI 投喂仿真模式 (`simulate`) + 本地一键还原 (`restore`)**：一致性保形仿真替换（`张明远 → 客户_001`、`8801002345 → 8899000001`），保持分组统计与逻辑关联；AI 分析完成后可通过本地映射文件一键还原。
  3. **提数 SQL / DDL 审计与脱敏改写 (`sql-audit`)**：词法级扫描（自动忽略 `--` / `/* */` 注释，完整支持 **CTE `WITH`、`UNION` 与子查询**），识别 L2–L4 敏感字段，预警 `SELECT *`、缺 `WHERE` / 行数限制等超范围风险，一键生成可执行脱敏 SQL（支持 **Oracle / MySQL / PostgreSQL / Hive**）。
  4. **仅安检扫描 (`scan`)**：不修改文件，仅输出逐条定位的《敏感数据风险核验清单》与分级汇总（Markdown + JSON）。

---

## 快速安装

### 方式一：作为 Agent Skill 安装（支持 Claude Code / Antigravity / Codex / Cursor 等）

使用 `skills` CLI 一键安装：

```bash
npx skills add somenzz/shuan-tuomin-bao
```

或直接克隆到本地对应客户端的 skills 目录：

```bash
# 通用 Agent Skills 目录
git clone https://github.com/somenzz/shuan-tuomin-bao.git ~/.agents/skills/shuan-tuomin-bao

# Claude Code
git clone https://github.com/somenzz/shuan-tuomin-bao.git ~/.claude/skills/shuan-tuomin-bao

# Antigravity / Gemini CLI
git clone https://github.com/somenzz/shuan-tuomin-bao.git ~/.gemini/skills/shuan-tuomin-bao
```

安装完成后，在对话中直接拖入文件或提供路径并说出需求即可自动触发，例如：
- “帮我用数安脱敏宝安检并脱敏这份 Excel，准备对外发送”
- “用数安脱敏宝帮我做 AI 投喂仿真脱敏，并保存本地还原映射”
- “帮我审计这个提数 SQL，并生成 Oracle 脱敏 SQL”

> 完整的新手图文口令指南请参阅：[docs/TUTORIAL.md](docs/TUTORIAL.md)

### 方式二：作为独立 Python 命令行工具使用

```bash
git clone https://github.com/somenzz/shuan-tuomin-bao.git
cd shuan-tuomin-bao

# 1. 外发严控脱敏（生成脱敏文件 + Markdown/JSON 核验报告）
python3 scripts/shuan_guard.py mask examples/01_客户持仓与资金汇总表_模拟数据.xlsx --mode strict --output-dir ./output

# 2. AI 投喂仿真脱敏 + 生成本地还原映射
python3 scripts/shuan_guard.py mask examples/05_AI投喂分析客户清单_模拟数据.csv --mode simulate --save-mapping --output-dir ./output

# 3. 本地一键还原 AI 输出报告中的仿真代号
python3 scripts/shuan_guard.py restore ./output/ai_report.md --mapping ./output/05_AI投喂分析客户清单_模拟数据_本地还原映射_严禁外发.json --output ./output/ai_report_restored.md

# 4. 仅扫描安检（不改文件）
python3 scripts/shuan_guard.py scan examples/04_系统配置与日志排查片段_模拟数据.py --report ./output/scan_report.md

# 5. 提数 SQL / DDL 分级审计与多方言脱敏改写（oracle / mysql / postgresql / hive）
python3 scripts/shuan_guard.py sql-audit examples/03_业务提数申请与SQL脚本_模拟数据.sql --dialect oracle --output-dir ./output

# 6. 目录批量脱敏（跨文件共享一致仿真映射）
python3 scripts/shuan_guard.py mask ./my_docs --mode simulate --save-mapping --recursive --output-dir ./output

# 7. stdin 管道脱敏 + 自定义内网域名/敏感词 + CI 门禁（检出 L4 返回退出码 3）
cat app.log | python3 scripts/shuan_guard.py mask - --internal-domain mycorp.com --extra-words "ProjectApollo" --fail-on L4
```

### 自定义规则配置（`--config rules.json`）

```json
{
  "internal_domains": ["mycorp.com", "intra.company.net"],
  "custom_words": ["ProjectApollo", "内部核心代号"],
  "custom_regexes": [
    {
      "name": "内部工号",
      "pattern": "\\bEMP-\\d{6}\\b",
      "level": "L2",
      "replacement": "EMP-******"
    }
  ],
  "whitelist_words": ["测试占位手机号"]
}
```

---

## 目录结构

```text
shuan-tuomin-bao/
├── SKILL.md                                           # Agent Skill 定义与执行工作流规范
├── README.md                                          # 项目说明文档
├── LICENSE                                            # MIT 开源许可证
├── docs/
│   └── TUTORIAL.md                                    # 零基础使用教程与场景口令大全
├── scripts/
│   ├── shuan_guard.py                                 # 核心引擎（纯 Python 标准库，零依赖）
│   └── self_test.py                                   # 7 大自动化验证与静态安全审计套件
├── references/
│   ├── classification_and_masking_standard.md         # JR/T 0158 敏感数据分类分级与脱敏规范
│   └── sql_masking_templates.md                       # Oracle/MySQL/PostgreSQL/Hive 脱敏模板库
└── examples/                                          # 5 份 100% 虚构模拟测试样例
    ├── 01_客户持仓与资金汇总表_模拟数据.xlsx
    ├── 02_高净值客户服务周报_模拟数据.docx
    ├── 03_业务提数申请与SQL脚本_模拟数据.sql
    ├── 04_系统配置与日志排查片段_模拟数据.py
    └── 05_AI投喂分析客户清单_模拟数据.csv
```

---

## 运行自动化测试与安全审计

```bash
python3 scripts/self_test.py
```

测试套件覆盖（共 10 项自动化测试）：
1. GB 11643 身份证校验 & Luhn 银行卡校验防误报测试
2. Excel (`.xlsx`) 样式 + `SUM` 公式无损保留 + `sharedStrings.xml` / 公式缓存 / 批注全 ZIP 零泄露测试
3. Word (`.docx`) 跨 Run 拆分身份证 + 表格 + 正文 + 元数据清理测试
4. PowerPoint (`.pptx`) 表格列头上下文脱敏与元数据清理测试
5. 提数 SQL / DDL 分级审计（4 大数据库方言 + CTE / UNION / 注释感知）测试
6. 研发代码硬编码密钥 / JDBC / 内网 IP / 明文日志 + 多行 PEM 私钥块拦截测试
7. CSV AI 投喂仿真替换 + 本地还原闭环测试
8. 目录批量处理与跨文件一致性映射测试
9. 自定义规则配置 / 白名单 / `stdin` 管道 / `--fail-on` CI 门禁测试
10. AST 静态安全合规审计（确保引擎零联网、零外部依赖、零高危系统调用）

---

## 安全声明

- 本仓库 `examples/` 目录中的所有姓名、证件号、卡号、密钥与地址均为 **100% 虚构测试数据**。
- 工具默认永不覆盖原文件，脱敏结果始终输出为独立新文件。
- 使用 `--save-mapping` 生成的 `*_本地还原映射_严禁外发.json` 包含真实敏感数据映射，**严禁提交至 Git 仓库、外发或上传第三方平台**，使用完毕请及时删除（`.gitignore` 已默认忽略）。

## License

[MIT License](LICENSE) © 2026 [somenzz](https://github.com/somenzz)
