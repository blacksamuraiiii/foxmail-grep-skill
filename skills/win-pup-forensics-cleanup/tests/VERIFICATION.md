# 验证记录

验证日期：2026-12-30。

| 环境 | 结果 |
| --- | --- |
| Windows PowerShell 5.1.19041.7802（64 位） | 141 / 141 通过，退出码 0（含离线 Python 快照/差异与辅助脚本断言） |
| PowerShell 7.7.1 | 141 / 141 通过，退出码 0（同上） |

入口：`tests/run-tests.ps1`。测试输出位于本机非同步临时目录下的 `win-pup-skill-tests/<run-id>/`，含夹具、模拟脚本、各次输出和 `test-results.json`，不提交个人路径或测试流水。

覆盖：生产脚本语法和 ASCII 编码；危险根/祖先路径、允许目录边界（含嵌套根）、路径规范化、Windows 路径别名和重解析点；两个注册表视图的共享容器拒绝和持久化叶项；同时间戳目录保留；取证错误记录和二进制路径解析；复核成功、错误、未覆盖、残留、仍加载驱动与运行中孤儿服务；清单哈希、快照、机器身份、空值注册表值名和旧接口拒绝；示例清单可加载；预览保留文件；共享 Svchost 成员；备份失败门控和清理脚本阻止删除。

成功处置链通过 tests/stateful-mocks.ps1 的可变内存状态与调用记录验证，保留生产脚本控制流：服务备份、停用、停止、删除及重启状态；Svchost 成员删除；任务 XML 备份与删除（含清理脚本独立处置、XML 不可解析时阻止）；注册表键及命名/默认值备份删除；精确进程身份和终止；夹具文件删除；重启删除列表保留既有成对操作、追加和写后核验，登记失败不产生 PENDING。失败用例验证服务备份/停止失败、任务导出失败、任务 XML 无效和重启列表写入不一致的处理。

手工复核检查覆盖基线/最终阶段、批次、时间格式、未来时间、缺失证据和最近修改记录；旧阶段或修改前的 PASS 显示 SKIP。证据文件锚点、修改时间与 SHA256 现由 `Assert-CurrentReview` 做一致性校验，结果 `results.json` 记录 `evidenceSha256`/`evidenceMtime`；证据内容真实性仍由人或 agent 审阅。

本轮新增 `tests/review-contract-tests.ps1`（纯 ASCII 合成夹具与 Mock，共 24 个用例）：精确 `App Paths`/`ProgID` 叶键放行与黑名单/容器根/通配符拒绝、`expectedData` 绑定默认值不匹配阻止删除；内置驱动默认路径与 CIM `PathName` 回退、每用户模板 `ServiceDll` 回退（正常布局退出码 0 无 ERROR）、真缺注册键/真缺二进制与 DLL 判 FAIL 退出码 1、`unknown` 以 `INFO` 单列、`-BaselineVerifyDir` 差集 NEW problems 判定与 `results.json` 路径/目录入参；`run-started.json` 字段与脚本 SHA256/技能版本（含 `.ops-client-managed` 读取与 `unknown` 回退）、`transcript` 头记录、`results.json` 增量 `completed=false` 与收尾 `completed=true`、`Test-CaseRunCompleted` 四种新旧中断/完成目录组合；`register-manual-mutation.ps1` 更新 `last-mutation.json`（`lastChangeKind=manual`、`rebootRequired`/`hasPending`）且不改动既有 `results.json`、写审计 JSONL、空 reason 或无 CaseId 拒绝；`NA` 的 reason/范围/重启门控（含手工登记 `rebootRequired` 门控）与退出码 0 不计 skipped、注入 `LastBootTime` 的 `post-reboot` PASS 正反分支、`#锚点` 存在性、mtime 默认容差 0 与显式容差、`-ReviewFile` 解耦保持批准 `plan.json` 哈希不变及 mismatch ERROR；采集器 `finished`/`complete` 分离、错误段 DONE 中 `complete=false` 与准确尾注、`PASS_WITH_ITEM_ERRORS` 状态与续采兼容、PARTIAL 与默认未启用 SKIP 对 `complete` 的影响；独立复核加固用例：双反斜杠空段与 `TypeLib` 等共享容器拒绝、`expectedData` TOCTOU 不匹配阻断、默认驱动 `.sys` 缺失判 FAIL 退出码 1、手工 marker 不掩盖官方运行中断/PENDING/重启待办、无 marker 时最近官方未完成拒绝 NA、普通正文行冒充锚点与空 `#` 拒绝、无证据 NA 含哈希字段、`Get-BinaryPath` 前缀与边界参数化、新格式完成判据与 transcript `Results: ` 结束行、`-PlanHash`/`-CaseId` 显式传参不被覆盖、基线 JSON 损坏记 ERROR 且 `completed=true`、unknown-only 时 exit 0 并提示 INFO。

采集专项夹具覆盖逐段落盘/状态契约/DONE 顺序、续采身份与参数绑定及保留文件哈希、项级错误、预算截断、命名外壳处理器的默认 CLSID、HKCU 覆盖与多视图保留、32 位 BHO 服务器、无需家族正则的 IconHandler 初始发现、外壳菜单命令行原文、无法解析的 CLSID、条目上限与时间预算的停止行为、双视图去重与视图差异保留、类别 GUID 键名优先、未解析 BHO 保留来源视图、不可读类别使该段记 ERROR、解析中途用完预算不报 UNRESOLVED、去重按 Ordinal 精确比较、退出码只返回单个整数并在 DONE 写失败时回写 `complete=false`，以及正确用户 32 位 COM 叶键/共享容器校验。tests/shell-collection-tests.ps1 从 bounded-worker.ps1 提取函数并替换 Open-ShellStore 接缝，只用内存注册表对象；07 段另有一例真实只读运行，确认输出为文本行且在预算内结束。覆盖限制触发时该段必须记 PARTIAL、读错必须让该段记 ERROR，已有夹具断言。原生命令测试实际启动只执行 exit 5/0 的 cmd.exe，验证没有 PowerShell 异常时的退出码错误仍被记录，错误队列在节间清空。

快照/差异专项（tests/snapshot-diff-tests.py，由 run-tests.ps1 调用）只使用临时目录和生成的快照 JSON/内存对象：检查脚本帮助、目录清单与字节数、截断时退出码 2、差异各节计数、释放空间、新增待重启项、目标外新增判为意外、覆盖缺口不被当成干净结果；单侧 `unavailable` 的服务只标“不可判为删除”且不计入摘要；仅远程快照的进程面两侧 `unavailable` 按设计性不可比、不产生覆盖缺口，其他面两侧 `unavailable` 仍记缺口并退 2；计划任务参数变化进入 changed，`enabled=null` 与 `"true"` 不产生伪变化；JSON 不内嵌完整快照。目录夹具用 `mock.patch` 让真实 `list_directory()/sec_dirs()` 对临时目录的 `os.stat` 抛 `WinError 5`，再走差异脚本：`ok` → `unreadable` 不计删除（`unjudged_files`），`ok` → `missing` 仍计真实删除；另一侧条目缺失（未采集）和 `truncated=true` 均不计删除并退 2；无 `meta.coverage` 的旧快照即使后侧为 `missing` 也按“覆盖未知”不可判定，不计 4,321 字节，目录和顶层目录各一例；可读目录的确认删除与越界变化在另一个目录不可读时仍照常报告；顶层目录 `ok` → `unreadable` 不计删除；摘要对 `partial`/`unavailable` 面不写 0，不可读目录显示“不可读”与 `-`。另覆盖远程全部注册面被拒时 stderr 与 `meta.errors` 追加 IPC$ 会话提示、空 `<Settings/>` 读取不触发 ElementTree 真值警告且 `Enabled` 值可读、svchost 命名值、机器级 SearchScopes 实际路径、BHO 默认值用空字符串名读取。另在本机做过一次只读全量快照（非提权，任务目录按 `partial` 记录），并用带 `coverage=ok` 标注的旧案件快照验证差异可复现 13 个卸载项、5 个驱动、579 个文件与 594 MB 释放空间；未修改系统状态。

受限采集专项使用 tests/bounded-probe-tests.ps1 的小型生成目录/文件：检查顶层规模、名称与时间桶、项数和哈希字节预算、重解析点及祖先、实际文件哈希、限量日志尾部、配置数字字段/域名与 URL 凭据排除、文本行数、二进制拒绝和未启用/无命中/部分状态。超时用例只启动并终止本测试创建的睡眠工作进程，不终止其他进程；被终止的 worker 不产生采集错误，只有 `worker-timeout` 限制。

验证以生成夹具和模拟系统接口为主，文件成功删除仅针对本次生成的夹具；未对真实服务、驱动、任务、注册表、进程或用户软件执行处置。个别用例只读枚举本机计划任务，或以无效参数运行采集器入口。`scripts/collect-lite-ps2.ps1` 在本机做只读冒烟（输出到临时目录），未在 PowerShell 2.0 真机重跑。测试夹具中的 PASS 手工记录是模拟输入，不是本机清理验收结果。真实机器上仍需现场取证、清单授权、管理员预览、重启后核验及证据评审；本记录不证明任何设备已清理完成，也不等于所有 Windows 环境、共享注册表区域或并发情况已穷尽验证。

夹具根目录需要使用非同步的本地目录，且先规范化路径；云占位属性和 Windows 短路径会影响直接字符串比较。Windows PowerShell 5.1 的原生程序 stderr 以错误记录捕获，预期拒绝测试据退出码和输出核验。
