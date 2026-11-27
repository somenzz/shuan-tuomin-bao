---
name: shuan-tuomin-bao
description: >
  「数安脱敏宝」(ShuAn TuoMin Bao) — Local, zero-dependency PII masking, lossless Office
  (Excel/Word/PPT) data redaction, secret scanning, and SQL masking audit skill.
  文档、表格、代码、SQL外发与AI投喂一键安检脱敏技能。基于《证券期货业数据分类分级指引》（JR/T 0158）与
  “确定性本地Python引擎 + AI模型语义研判”双核架构，纯 Python 标准库零依赖、零外部联网，
  支持单文件/目录批处理/stdin 管道、自定义规则与 CI 门禁，支持 Excel/Word/PPT/CSV/TXT/代码/SQL/截图的
  敏感信息自动识别、合规分级、格式无损脱敏（外发严控模式 / AI投喂仿真模式 / 提数SQL脱敏审计模式）及核验清单生成。
  Use whenever the user asks to mask/redact PII or sensitive data before sharing files or feeding
  them to AI, audit secrets/credentials in code or logs, or audit and rewrite SQL queries with masking.
  当用户需要对外发文件脱敏、投喂AI前隐私清洗、敏感数据自查、排查代码密钥/明文日志、
  或审核提数SQL并生成脱敏SQL时触发本技能。
version: 1.1.0
author: somenzz
category: 数据安全与合规 / 办公与研发提效
---

# 数安脱敏宝（ShuAn TuoMin Bao）

> **定位**：帮助金融/证券从业者、职场办公人员与开发者在 **15 秒内** 完成文件外发、AI 投喂、提数 SQL 与代码共享前的专业级数据安全安检与无损脱敏。  
> **核心理念**：**确定性规则引擎兜底（零幻觉、不破坏格式） + AI 模型语义增强（查隐性风险、给合规建议）**。

---

## 一、 适用场景与触发指令

当用户提出以下任一需求（或拖入本地文件/粘贴文本、SQL、代码、截图）时，立即启用本技能：

1. **模式一：外发严控模式（`strict`，默认）**
   - 典型口令：“帮我安检并脱敏这份文件”“外发前把客户敏感信息打码”“检查这份表格/报告能不能外发”。
   - 适用对象：对外邮件附件、跨部门共享文档、汇报材料、监管/合作方交换文件。
   - 效果：高安全星号掩码（如 `张**`、`320501********1234`、`138****5678`），**保留原 Excel/Word/PPT 样式、表格与公式**。

2. **模式二：AI 投喂仿真模式（`simulate`）**
   - 典型口令：“帮我做 AI 投喂脱敏”“把客户数据仿真替换后再分析”“脱敏但要保留关联关系，后续我要还原”。
   - 适用对象：把业务表格、客户清单、运营报告投喂给 AI 做归纳/统计/分析前，或研发测试造数。
   - 效果：**一致性保形仿真替换**（同一客户/账号在全文始终映射为同一个仿真代号，如 `张明远 → 客户_001`、`8801002345 → 8899000001`），不破坏分组统计与逻辑关联；支持保存本地映射文件，分析结束后可一键本地还原（`restore`）。

3. **模式三：提数 SQL 审计与脱敏改写模式（`sql-audit`）**
   - 典型口令：“帮我审一下这个提数 SQL”“看看这条 SQL 涉及几级敏感数据，顺便生成脱敏 SQL”“帮我检查建表 DDL 的数据分级”。
   - 适用对象：业务/数据/研发提数申请预检、数据安全初审、DDL 字段分类分级。
   - 效果：自动识别 SQL/DDL 中的证券敏感字段并映射 1–4 级分级，预警 `SELECT *`、缺筛选条件等超范围风险，**一键输出可直接执行的脱敏 SQL（支持 MySQL / Oracle / PostgreSQL / Hive）**。

4. **模式四：仅安检模式（`scan`）**
   - 典型口令：“只扫描不改文件，看看里面有哪些敏感信息”“帮我出份数据安全自查清单”。
   - 效果：不生成修改文件，仅输出逐条定位的《敏感数据风险核验清单》与分级汇总。

---

## 二、 标准执行工作流（双核协同，严格按序执行）

### Step 1：确认输入与目标模式
- 识别用户提供的材料类型：
  - **本地文件**（`.xlsx` / `.docx` / `.pptx` / `.csv` / `.tsv` / `.txt` / `.md` / `.sql` / `.py` / `.java` / `.js` / `.json` / `.yaml` / `.log` 等）→ 优先调用本地 Python 脚本 `scripts/shuan_guard.py` 执行确定性检测与无损处理。
  - **纯文本粘贴**（邮件草稿、SQL、代码片段、对话记录）→ 可先将文本写入临时文件调用 `scripts/shuan_guard.py`，或按 `references/classification_and_masking_standard.md` 严格逐条执行。
  - **图片/截图** → 先调用 AI 客户端自带图片识别（OCR）提取文字与表格内容，再送入 `scripts/shuan_guard.py` 做确定性敏感项复核，并明确指出截图中需打码的坐标/区域。
- 若用户未指定模式：
  - 输入为 `.sql` 或提数需求描述 → 默认使用 **模式三（`sql-audit`）**；
  - 用户提及“AI 投喂 / 分析 / 测试造数 / 可还原” → 使用 **模式二（`simulate`）**；
  - 其他情况 → 默认使用 **模式一（`strict` 外发严控模式）**。
- 若用户想直接体验但手头没有文件 → 主动引导使用本技能内置模拟样例 `examples/` 目录下的 5 份开箱即用仿真文件（全部为虚构数据）。

### Step 2：调用本地确定性引擎（第一核：零幻觉、无损处理）
> 本技能脚本基于 **纯 Python 3 标准库（零第三方依赖、零外部联网）**，可在用户本机直接运行。

根据模式执行对应命令（`<SKILL_DIR>` 为本技能所在目录）：

```bash
# 1. 外发严控脱敏（支持单文件或整个目录 --recursive，自动清理 sharedStrings/公式缓存/文档元数据）
python3 "<SKILL_DIR>/scripts/shuan_guard.py" mask "<输入文件或目录>" --mode strict --output-dir "<输出目录>"

# 2. AI 投喂仿真脱敏（一致性仿真替换 + 生成本地还原映射；目录批处理跨文件共享一致映射）
python3 "<SKILL_DIR>/scripts/shuan_guard.py" mask "<输入文件或目录>" --mode simulate --save-mapping --recursive --output-dir "<输出目录>"

# 3. 仅扫描安检（支持文件/目录/stdin '-'，可配 --fail-on L3|L4 作为 CI/预提交门禁）
python3 "<SKILL_DIR>/scripts/shuan_guard.py" scan "<输入文件或目录>" --report "<报告路径.md>" --fail-on L4

# 4. 纯文本直接管道脱敏（无需写临时文件）
cat draft.txt | python3 "<SKILL_DIR>/scripts/shuan_guard.py" mask - --mode strict --internal-domain mycorp.com

# 5. 提数 SQL / DDL 敏感分级审计与脱敏 SQL 生成（支持 CTE/UNION/子查询，dialect 可选 oracle/mysql/postgresql/hive）
python3 "<SKILL_DIR>/scripts/shuan_guard.py" sql-audit "<SQL文件或目录>" --dialect oracle --output-dir "<输出目录>"

# 6. AI 分析完成后，使用本地映射文件将仿真代号还原（仅限用户本地操作）
python3 "<SKILL_DIR>/scripts/shuan_guard.py" restore "<AI输出文件路径>" --mapping "<本地映射.json>" --output "<还原后文件>"
```

> 可通过 `--config <rules.json>`、`--internal-domain <domain>`、`--extra-words <words>` 按需追加企业内部域名、项目代号、自定义正则或白名单，无需修改源码。

### Step 3：AI 模型语义增强复核（第二核：查隐性风险）
在获得 `shuan_guard.py` 的结构化检测结果后，由当前 AI 模型补充执行以下**确定性正则难以覆盖的语义审查**（参考 `references/classification_and_masking_standard.md`）：
1. **隐性敏感上下文排查**：如未带标签的客户姓名、特定大客户画像（如“苏州某上市科技公司实控人”）、未公开投行项目名称/并购标的、内部未发布研究观点、交易策略核心参数、违规收益承诺措辞等。
2. **数据聚合与最小必要评估**：判断整体数据量级、字段组合（如“姓氏 + 营业部 + 精确持仓市值”可能重识别特定客户）是否仍存在间接识别风险。
3. **合规处置建议**：依据《证券期货业数据分类分级指引》（JR/T 0158）与《个人信息保护法》给出简明、可落地的放行/整改建议。

### Step 4：输出标准化结果与《核验清单》
每次任务完成后，必须按以下清晰结构向用户交付结果，便于用户 **10 秒内完成人工复核**：

1. **安检结论卡片**：风险等级（🔴高危阻断 / 🟠中危需脱敏 / 🟢低危可放行）、命中敏感项总数、分级分布（L4 / L3 / L2）、处理耗时。
2. **交付文件清单**：脱敏后成品文件路径、核验报告路径、（如启用仿真模式）本地映射文件路径及安全保管提示。
3. **敏感信息核验清单（表格）**：列出关键命中位置（Sheet/行/列或段落/行号）、敏感类型、合规分级、脱敏前（自动局部遮蔽展示，**不在对话记录中明文复述高危敏感值！**）→ 脱敏后效果。
4. **语义复核与合规提醒**：列出第二核发现的隐性风险或“放行前最后核对项”；若是 SQL 模式，直接附上**可直接复制运行的脱敏 SQL**。

---

## 三、 内置参考资料与模拟测试样例

- **合规与脱敏规则手册**：[references/classification_and_masking_standard.md](references/classification_and_masking_standard.md)
- **多数据库 SQL 脱敏函数模板**：[references/sql_masking_templates.md](references/sql_masking_templates.md)
- **开箱即用模拟测试样例包**（全部为虚构仿真数据，下载即可体验）：
  - `examples/01_客户持仓与资金汇总表_模拟数据.xlsx`（多 Sheet 带颜色样式与 SUM 公式的证券 Excel 表格）
  - `examples/02_高净值客户服务周报_模拟数据.docx`（含正文与表格的证券业务 Word 报告）
  - `examples/03_业务提数申请与SQL脚本_模拟数据.sql`（含建表 DDL 与高敏提数 SELECT 语句）
  - `examples/04_系统配置与日志排查片段_模拟数据.py`（含硬编码密钥、JDBC 密码、明文敏感日志的研发代码）
  - `examples/05_AI投喂分析客户清单_模拟数据.csv`（适合体验“AI 投喂仿真模式 + 本地还原”）

---

## 四、 安全与合规铁律（强制遵守）

1. **绝不明文二次暴露**：在向用户展示的对话回复与核验清单中，所有命中的身份证号、银行卡号、资金账号、密钥密码等 L3/L4 原始值**必须局部遮蔽显示**（脚本已内置安全预览），禁止在日志或报告中完整明文打印原始敏感信息。
2. **绝不覆盖原始文件**：默认将脱敏结果输出为新文件（附加 `_已脱敏_外发版` / `_已脱敏_AI仿真版` 后缀），严禁原地覆盖用户的原始业务文件。
3. **本地映射严格隔离**：若用户启用 `--save-mapping` 生成了仿真还原映射文件（`*_本地还原映射_严禁外发.json`），必须醒目提醒用户：**该文件包含原始敏感数据，严禁上传、外发或投喂给任何第三方平台，使用完毕后立即删除！**
4. **纯本地运行承诺**：本技能的确定性检测与脱敏脚本 100% 在用户本机离线运行，不向任何外部网络地址传输数据；配合本地或私有化部署的 AI 模型即可实现数据全程不出本地环境。
