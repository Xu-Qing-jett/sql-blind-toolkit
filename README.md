# SQL 盲注工具包

一套**零依赖、中文文档齐备**的 SQL 布尔盲注自动化工具，面向 CTF 与**授权范围内**的渗透测试练习。

盲注的本质是不断向数据库问「这个条件成立吗」，靠页面差异判断答案。当 TRUE / FALSE 两种响应对某条 payload 来说长得一模一样时，脚本就会"瞎"，最后抽出一堆 `\x7f`（等于什么都没抽到）。所以这套工具在设计上强制 **先诊断，再抽取**。

## 三步走

| 步骤 | 做什么 | 入口 |
|---|---|---|
| 1 | 诊断：试出哪种 payload / 闭合方式真的能用 | `1_diag.bat` → `diag.py` |
| 2 | 抽取：二分法把数据一位一位问出来 | `2_extract.bat` → `run_extract.py` |
| 3 | 抽不到 flag 时，爆破真实表名 / 列名 | `3_tables.bat` → `brute_tables.py` |

诊断只花十几个请求，却能避免后面几百个请求全白跑。

## 文件说明

| 文件 | 作用 |
|---|---|
| `bool_blind.py` | 主程序：自动探测长度 + 二分抽取 + 并发加速 + 抗页面抖动 |
| `diag.py` | 自动诊断：试出可用的注入形状与 payload，结论写入 `last_result.json` |
| `run_extract.py` | 读诊断结论，按那个 payload 结构抽取 flag / 库名 / 表列 |
| `brute_tables.py` | 表名 / 列名存在性爆破（`information_schema` 不可用时） |
| `showdiff.py` | 并排打印几种 payload 的响应原文，让你亲眼看到 TRUE / FALSE 的差异 |
| `1_diag.bat` / `2_extract.bat` / `3_tables.bat` | Windows 双击入口 |
| `开始看这里.md` | 30 秒上手指南 |
| `SQLi_Guide.md` | 大白话手册，出错先查这个 |
| `README_advanced.md` | 参数细节、原理、排查表 |
| `TABLE_NAMES.md` | 表名 / 列名不是 flag 时的处理思路 |

## 环境要求

- Windows（用 `.bat` 入口）或任意平台直接跑 `.py`
- Python 3.6+
- **无第三方依赖**，纯标准库，不需要 `pip install`

## 快速开始

双击方式：

```bat
:: 1) 诊断 —— 用 * 标出注入位置
1_diag.bat
:: URL   : http://target/login?username=111*&password=111
:: VALUE : 111

:: 2) 诊断显示 OK 之后抽取
2_extract.bat

:: 3) 抽不到 flag 就去爆破表名
3_tables.bat
```

或者直接用 Python：

```bash
python diag.py --url "http://T/Less-8/?id=*" --base 1
python bool_blind.py --url "http://T/Less-8/?id=1*" --preset gt-id --probe
python showdiff.py --url "http://T/login?username=111*&password=111" --base 111
```

三个最容易踩的坑：

1. `*` 是「这里塞 SQL 代码」的占位符，放在你能注入的那个参数上。
2. 原值要告诉脚本（`--base 111`），不写默认是 `1`，用户名就变成 `1` 了。
3. `AND` 要求左边成立，`or` 不要求；不确定用户名存不存在时，一律用 `or` 结构。

## 免责声明

本项目仅供**学习、CTF 比赛，以及获得明确授权的渗透测试**使用。
请勿对未授权的目标发起任何请求。因滥用本工具产生的一切后果由使用者自行承担。
