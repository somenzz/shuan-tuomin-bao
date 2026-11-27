-- ============================================================================
-- 模拟测试样例：业务部门临时提数 SQL 与客户资产表 DDL（100% 虚构表结构）
-- 演示能力：DDL 自动分类分级（JR/T 0158） + 提数合规风险预警 + 脱敏 SQL 一键改写
-- ============================================================================

CREATE TABLE demo_cust_asset_info (
    cust_id          VARCHAR2(16)   NOT NULL COMMENT '客户号/资金账号',
    cust_name        VARCHAR2(64)   NOT NULL COMMENT '客户姓名',
    id_card_no       VARCHAR2(18)   NOT NULL COMMENT '居民身份证号',
    mobile_phone     VARCHAR2(20)            COMMENT '手机号码',
    bank_card_no     VARCHAR2(32)            COMMENT '三方存管银行卡号',
    secu_acct_sh     VARCHAR2(16)            COMMENT '沪市股东代码',
    trade_pwd_hash   VARCHAR2(128)           COMMENT '交易密码凭证',
    home_address     VARCHAR2(256)           COMMENT '家庭住址',
    email_addr       VARCHAR2(128)           COMMENT '电子邮箱',
    branch_name      VARCHAR2(64)            COMMENT '所属营业部',
    total_asset_amt  NUMBER(18, 2)           COMMENT '总资产(元)',
    risk_level       VARCHAR2(16)            COMMENT '适当性风险等级',
    biz_date         VARCHAR2(8)             COMMENT '统计日期'
);

-- 业务申请原 SQL（存在多处未脱敏高敏字段、提取 L4 密码字段及缺少行数限制等问题）
SELECT
    t.cust_id,
    t.cust_name,
    t.id_card_no,
    t.mobile_phone,
    t.bank_card_no,
    t.secu_acct_sh,
    t.trade_pwd_hash,
    t.home_address,
    t.email_addr,
    t.branch_name,
    t.total_asset_amt,
    t.risk_level
FROM demo_cust_asset_info t
WHERE t.biz_date = '20261125'
  AND t.total_asset_amt >= 1000000;
