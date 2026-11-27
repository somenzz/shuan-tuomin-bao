# 证券提数 SQL 敏感字段脱敏函数模板库

> 供「数安脱敏宝」模式三（`sql-audit`）在审核业务提数 SQL 与生成可执行脱敏 SQL 时参考，覆盖金融与企业常用数据库方言（Oracle / MySQL / PostgreSQL / Hive）。

---

## 一、 常见证券敏感字段语义映射

| 敏感类别 | 分级 | 常见英文列名关键字（不区分大小写） | 常见中文列名关键字 |
| :--- | :---: | :--- | :--- |
| 认证凭证/密码 | **L4** | `password`, `passwd`, `pwd`, `secret`, `token`, `api_key`, `private_key`, `trade_pwd` | 密码、口令、密钥、交易密码 |
| 银行卡号 | **L4** | `bank_card`, `bank_acct`, `card_no`, `debit_card`, `bank_account` | 银行卡号、银行账号、三方存管账号 |
| 身份证件号 | **L3** | `id_no`, `id_card`, `cert_no`, `cert_id`, `identity_no`, `id_num`, `zjbh` | 身份证、证件号、证件号码 |
| 资金账号/客户号 | **L3** | `fund_acct`, `fund_account`, `client_id`, `cust_id`, `cust_no`, `zjzh`, `khh` | 资金账号、客户号、客户代码 |
| 股东代码 | **L3** | `secu_acct`, `stock_acct`, `holder_code`, `gddm`, `gdzh`, `shareholder` | 股东代码、股东账号、证券账户 |
| 手机/联系电话 | **L3** | `mobile`, `phone`, `tel`, `cellphone`, `contact_phone`, `sjhm`, `lxdh` | 手机、手机号、联系电话、移动电话 |
| 客户姓名 | **L3** | `cust_name`, `client_name`, `user_name`, `real_name`, `khxm`, `xm`, `investor_name` | 客户姓名、姓名、投资者名称、开户人 |
| 详细地址 | **L3** | `address`, `home_addr`, `cust_addr`, `cert_addr`, `lxdz`, `jtdz` | 联系地址、家庭住址、证件地址 |
| 电子邮箱 | **L2** | `email`, `mail`, `e_mail`, `dzyx` | 邮箱、电子邮件 |
| 敏感资产/持仓 | **L3** | `total_asset`, `market_val`, `balance`, `avail_amt`, `position_val`, `zzc`, `kyzj` | 总资产、持仓市值、可用资金、账户余额 |

---

## 二、 各数据库标准脱敏表达式

### 1. Oracle
- **客户姓名**：`SUBSTR(col, 1, 1) || RPAD('*', GREATEST(LENGTH(col) - 1, 1), '*')`
- **身份证号**：`SUBSTR(col, 1, 6) || '********' || SUBSTR(col, -4)`
- **手机号**：`SUBSTR(col, 1, 3) || '****' || SUBSTR(col, -4)`
- **银行卡号**：`SUBSTR(col, 1, 6) || '**********' || SUBSTR(col, -4)`
- **资金账号/股东代码**：`SUBSTR(col, 1, 2) || '******' || SUBSTR(col, -2)`
- **详细地址**：`SUBSTR(col, 1, 6) || '********'`
- **电子邮箱**：`SUBSTR(col, 1, 1) || '***@' || SUBSTR(col, INSTR(col, '@') + 1)`
- **密码/密钥（L4）**：`'[禁止提取L4凭证字段]'`（建议直接从 SELECT 列表中移除！）

### 2. MySQL
- **客户姓名**：`CONCAT(LEFT(col, 1), REPEAT('*', GREATEST(CHAR_LENGTH(col) - 1, 1)))`
- **身份证号**：`CONCAT(LEFT(col, 6), '********', RIGHT(col, 4))`
- **手机号**：`CONCAT(LEFT(col, 3), '****', RIGHT(col, 4))`
- **银行卡号**：`CONCAT(LEFT(col, 6), '**********', RIGHT(col, 4))`
- **资金账号/股东代码**：`CONCAT(LEFT(col, 2), '******', RIGHT(col, 2))`
- **详细地址**：`CONCAT(LEFT(col, 6), '********')`
- **电子邮箱**：`CONCAT(LEFT(col, 1), '***@', SUBSTRING_INDEX(col, '@', -1))`
- **密码/密钥（L4）**：`'[禁止提取L4凭证字段]'`

### 3. PostgreSQL
- **客户姓名**：`LEFT(col, 1) || REPEAT('*', GREATEST(CHAR_LENGTH(col) - 1, 1))`
- **身份证号**：`LEFT(col, 6) || '********' || RIGHT(col, 4)`
- **手机号**：`LEFT(col, 3) || '****' || RIGHT(col, 4)`
- **银行卡号**：`LEFT(col, 6) || '**********' || RIGHT(col, 4)`
- **资金账号/股东代码**：`LEFT(col, 2) || '******' || RIGHT(col, 2)`
- **详细地址**：`LEFT(col, 6) || '********'`
- **电子邮箱**：`LEFT(col, 1) || '***@' || SPLIT_PART(col, '@', 2)`
- **密码/密钥（L4）**：`'[禁止提取L4凭证字段]'`

### 4. Hive / Spark SQL
- **客户姓名**：`CONCAT(SUBSTR(col, 1, 1), '**')`
- **身份证号**：`CONCAT(SUBSTR(col, 1, 6), '********', SUBSTR(col, -4))`
- **手机号**：`CONCAT(SUBSTR(col, 1, 3), '****', SUBSTR(col, -4))`
- **银行卡号**：`CONCAT(SUBSTR(col, 1, 6), '**********', SUBSTR(col, -4))`
- **资金账号/股东代码**：`CONCAT(SUBSTR(col, 1, 2), '******', SUBSTR(col, -2))`
- **详细地址**：`CONCAT(SUBSTR(col, 1, 6), '********')`
- **电子邮箱**：`CONCAT(SUBSTR(col, 1, 1), '***@', SPLIT(col, '@')[1])`
- **密码/密钥（L4）**：`'[禁止提取L4凭证字段]'`

---

## 三、 提数 SQL 最小必要合规红线
1. **禁止 `SELECT *`**：必须明确列出业务必需字段，防止表结构变更时顺带拖出高敏列。
2. **禁止提取 L4 凭证字段**：密码、密钥、Token、银行卡明文等严禁通过常规提数导出。
3. **强制范围约束**：涉及客户明细表（L3）的查询必须具备 `WHERE` 条件（如时间范围、特定营业部/业务范围）或聚合函数（`GROUP BY`），避免全量拖库。
4. **脱敏优先于明文**：如业务仅做统计或核对，一律优先在 SQL 源头完成脱敏或哈希（如 `MD5`/`SHA2` 加盐）后出库。
