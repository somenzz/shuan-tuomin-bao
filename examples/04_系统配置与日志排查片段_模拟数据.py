# -*- coding: utf-8 -*-
"""
模拟测试样例：证券业务接口排查脚本（100% 虚构配置与仿真数据）
演示能力：代码共享/AI排错前一键检测并清除 L4 硬编码密钥、JDBC 密码、内网地址及明文客户日志
"""

import logging

# [L4高危模拟] 数据库连接串与密钥硬编码
DB_JDBC_URL = "jdbc:mysql://sim_user:DemoDbPass2026!@10.22.105.33:3306/crm_demo?useSSL=false"
REDIS_URL = "redis://:RedisSimSecret8899@192.168.100.45:6379/0"
OPENAI_API_KEY = "sk-demoTestToken1234567890abcdefghij"
APP_SECRET = "DemoAppSecret_Sim_20261126_XYZ"
INTERNAL_GATEWAY = "https://gateway-uat.corp.internal:8443/api/v1/asset"


def debug_sync_customer():
    """[L3高危模拟] 排查日志中直接明文打印客户姓名、身份证、手机号与银行卡"""
    sample_payload = {
        "cust_name": "张明远",
        "fund_acct": "8801002345",
        "id_card": "320501198506181035",
        "phone": "13812345678",
        "bank_card": "6222021001123456789",
    }
    logging.info(
        "同步异常客户：客户姓名：林知行，资金账号：8801006789，"
        "身份证 320506199011222057，手机 13987654321，银行卡 6228480038123456782"
    )
    return sample_payload
