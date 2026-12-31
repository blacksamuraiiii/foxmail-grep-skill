# foxmail-grep-skill

Foxmail 本地邮件检索工具 `foxmail-grep`（只读、免密码、不启动 Foxmail），支持 Foxmail 7.2 / 7.0 / 7.1 / 6.x / 5.x。
fork 自 [cenglin123/cenglins-skills](https://github.com/cenglin123/cenglins-skills) 的 `skills/foxmail-grep`，本仓只保留这一个技能。

- 用法与原理：`skills/foxmail-grep/README.md`、`skills/foxmail-grep/SKILL.md`
- 版本适配研究方法与已知格式档案：`skills/foxmail-grep/refs/`

## 本 fork 的修改

只改 `skills/foxmail-grep/foxgrep.py`：

1. **正文分片漏读修复**：`Indexes/msgBody/` 实际按 mid 区间分片（`msgBody/`、`msgBody/1/`、`msgBody/2/` …，片数随邮件量增长），上游 `load_live()` 只读顶层一片，导致新邮件正文搜不到。现遍历 `msgBody` 下全部子目录合并。
2. **文件定位提速**：上游 `_mail_file_path()` 逐封 `os.path.isfile()` 探测两种布局，索引含已删历史时要跑数万次 stat。现一次 `os.scandir` 扫完 `Mails/` 三层建 mid→(路径, 大小) 表，后续查表。
3. **FXIS 状态字段（v0.2.0）**：`_parse_fxis_mails()` 读记录第 4 字节状态：0=正常（本地有文件）、1=已删（仅索引残留）、2=异常（内容不可信，主题置空）。实测本库 0/1/2 = 4286/30257/12。
4. **输出标注与统计（v0.2.0）**：`list/grep/show` 对状态 1 标 `[仅索引]`、状态 2 标 `[异常]`；`grep` 汇总行写「共 N 封命中（其中仅索引 M 封）」；JSON 增 `state` 字段。
5. **`--has-file`（v0.2.0）**：`list/grep` 只保留本地仍有文件的记录（排除索引里的已删历史）。
6. **extract 防误触发（v0.2.0）**：邮件状态为 1（仅索引）时直接报错退出，不再尝试 POP3 登录。

实测（Foxmail 7.2.25.563，16 GB 库、4295 个本地邮件文件、34552 条索引记录，WSL 读 /mnt/c）：

| 项 | 上游 | 本仓 |
|---|---|---|
| 正文可搜邮件 | 0 / 4295 | 4008 / 4295 |
| `--live grep` 正文命中 | 无 | 有，带正文片段 |
| `--live grep` 耗时 | 2 分 51 秒～6 分 12 秒 | 首次约 12 秒（建附件归属缓存），之后约 5 秒 |

## 安装

CC Switch「Skills → 仓库管理 → 添加仓库」：Owner `blacksamuraiiii`、Name `foxmail-grep-skill`、Branch `master`、Subdirectory `skills`。

```powershell
npx skills add blacksamuraiiii/foxmail-grep-skill --list
npx skills add blacksamuraiiii/foxmail-grep-skill -g --skill foxmail-grep
```

## 技能目录

<!-- skills:start -->

| Skill | 用途 |
|---|---|
| [`foxmail-grep`](skills/foxmail-grep/SKILL.md) | foxmail-grep |

<!-- skills:end -->

## 来源与许可

- 上游：[cenglin123/cenglins-skills](https://github.com/cenglin123/cenglins-skills)（GitHub fork）。
- 上游未声明开源许可证；本仓为 fork，未改变原许可状态，修改部分来自 [blacksamuraiiii](https://github.com/blacksamuraiiii)。
