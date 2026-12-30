# 处置清单与运行方法

## 清单契约

复制 plan.example.json 到案件目录，替换占位值并删除无关示例目标。不要直接运行示例。清单是本次处置范围，不是可疑名称库，不能填通配路径。

| 字段 | 格式与含义 |
| --- | --- |
| schemaVersion | 固定 1 |
| caseId / computer / userSid | 案件标识、计算机名、目标用户 SID；后两项必须与运行身份相符 |
| pupPattern | 可选，仅用于复核发现扫描；用完整产品/厂商特征，不用于删除 |
| allowedRoots | 允许删除目标所在根目录；实际目标必须是其严格子路径，任一列出的根（含嵌套根）本身都不可删除 |
| paths | 对象数组：path、kind=file/directory/shortcut；快捷方式需 expectedTarget，拼接 TargetPath、一个空格及 Arguments |
| registryKeys | 精确产品键、CLSID/BHO 叶键、`shell`/`shellex` 处理器叶键、`App Paths\<精确非空叶名>`，以及非黑名单的精确 `Classes\<ProgID>` 叶键（`Classes\WOW6432Node` 视图归一化后同规则）。允许字符串路径，或对象 `{ "key": "<路径>", "expectedData": "<期望默认值>" }`（给出 `expectedData` 时删除前核对默认值原值，不一致则阻止删除）。`App Paths` 根、空段或双反斜杠路径、通配符、危险/系统/共享 `Classes` 黑名单（`exefile`、`batfile`、`comfile`、`cmdfile`、`piffile`、`lnkfile`、`vbsfile`、`jsfile`、`scriptletfile`、`directory`、`folder`、`drive`、`file`、`*`、`TypeLib`、`Interface`、`AppID`、`SystemFileAssociations`、`Record`、`MIME` 等，大小写不敏感）以及 `Policies`、`Clients`、`RegisteredApplications`、`WOW6432Node` 容器根禁止删除 |
| registryValues | key、name、expectedData；name 空串表示默认值；以原始未展开的数据比较 |
| services / drivers | name、expectedPath；expectedPath 必须复制注册表 ImagePath 原值，不能复制已展开的 CIM 路径代替 |
| tasks | path、name、expectedActions；只支持 Exec 动作（Execute 空格 Arguments），多个动作用“ ; ”连接，无参数时保留末尾空格；ComHandler 等非 Exec 任务需人工处置 |
| processes | path；只终止可读取且精确匹配此路径的进程，执行前复查身份；paths 与 processes 一样受 allowedRoots 约束。**严禁填 `svchost.exe`（含 System32 与 SysWOW64）等系统共享宿主进程路径**——匹配按 `ExecutablePath` 终止所有同路径进程，填共享宿主会终止全机系统服务实例；寄生服务只走 `services`/`svchostGroups` |
| svchostGroups | name、expectedMembers；成员必须全部在 services 清单，不删除正常共享组 |
| reviewContext | id、phase=baseline/final、notBefore；每轮生成不同 id，以带时区的 ISO 8601 时间标记本轮复核起点 |
| manualChecks | name、status、evidence、reviewedAt、phase、contextId，以及 NA 必填的 `reason`；`status` 取 `PASS`/`FAIL`/`SKIP`/`NA`。phase 和 contextId 必须匹配本轮 reviewContext，初始用 SKIP；`NA` 仅限 `post-reboot-observation` 且必须带非空 `reason` |

可省略无关目标数组；computer/userSid/caseId 必填。顶层未知字段被拒绝，旧清单必须重新编制。所有 HKCU、环境变量、桌面路径均指运行用户；其他用户目标需明确 SID，并由适用权限与工作流覆盖，不切换管理员冒充目标用户。

当前支持删除普通文件/目录/快捷方式、精确注册表项，拆除服务/驱动/任务、自启值和 Svchost 组。恢复系统原值、WMI 删除、卸载应用等另行执行并留证，不虚构脚本覆盖。

64 位进程下当前用户 32 位 COM 的物理叶路径使用 HKCU:\SOFTWARE\Classes\WOW6432Node\CLSID\{完整GUID}；该 CLSID 叶键可列清单，Classes\WOW6432Node 及其 CLSID 容器不可整树删除。Windows 不同注册表分支的共享/重定向规则不同，不对所有 HKCU 路径机械添加 WOW6432Node；参照 [微软 WOW64 注册表共享与重定向说明](https://learn.microsoft.com/en-us/windows/win32/winprog64/shared-registry-keys)。

## 从证据生成清单

只从本次证据取值：`services`/`drivers.expectedPath` 复制 04/05 段里的 `REG ImagePath` 原值（保留 `%SystemRoot%`、引号与启动参数），不要复制 WMI `PathName`；`tasks.expectedActions` 复制 03 段的任务动作；`registryValues.expectedData` 复制导出/查询到的原始值；`paths` 使用 02、05 段和手工确认的绝对路径。清单中不要出现通配符或短片段。

## 提权运行

打开目标用户身份下的 64 位管理员 PowerShell，在该窗口直接执行以避免 Start-Process 的空格/正则引号丢失。下面路径均是占位示例。

处置前先取状态快照（`scripts/snapshot-pup-state.py`），外部工具清理后再取一次，用 `scripts/diff-pup-snapshots.py` 生成前后对照；快照与差异文件放案件目录，和证据一起归档。

第一轮用 `reviewContext.phase=baseline`、`manualChecks` 全部 SKIP（phase 同为 baseline）。基线因手工证据未填而返回 2 属正常：

~~~powershell
$skillPath = '<skill>'
$casePath = '<case>'
$planPath = Join-Path $casePath 'plan.json'
& "$skillPath\scripts\verify-clean.ps1" -Config $planPath -CaseDir $casePath -Phase baseline
~~~

预览处置：保持 baseline 批次不变（final 批次必须等外部卸载与最后重启后再建立），对同一份计划做 DryRun，批准针对该版本的哈希。卸载与最后重启完成后，再把复核记录切到 final 批次并复核；这一步只记录人工复核结论，不再执行处置。推荐把 `reviewContext` 与 `manualChecks` 放在独立的 `review-record.json` 里通过 `verify-clean.ps1 -ReviewFile <路径>` 传入，使已批准 `plan.json` 的字节与哈希逐字节不变（`review-record.json` 顶层只允许 `reviewContext`、`manualChecks` 及可选的身份核对字段 `caseId`、`planHash`；`caseId`/`planHash` 提供时须与计划一致，不一致记 `review-context` ERROR 并以退出码 1 结束）。不传 `-ReviewFile` 时从 `plan.json` 读取 `reviewContext`/`manualChecks`；传入 `-ReviewFile` 时以复核记录为准，忽略 `plan.json` 内嵌的 `reviewContext`/`manualChecks`。

~~~powershell
& "$skillPath\scripts\unprotect.ps1" -Config $planPath -CaseDir $casePath -DryRun
& "$skillPath\scripts\cleanup-residue.ps1" -Config $planPath -CaseDir $casePath -DryRun
~~~

读取两次生成目录中的 transcript.txt 和 results.json，呈现目标、依据、保留项及计划哈希。经授权且确认目标后，将日志显示的哈希作为固定字符串传入：

~~~powershell
& "$skillPath\scripts\unprotect.ps1" -Config $planPath -CaseDir $casePath -ApprovedPlanHash '<reviewed-sha256>'
# 按结果重启，核对状态，再完成正规卸载。
& "$skillPath\scripts\cleanup-residue.ps1" -Config $planPath -CaseDir $casePath -ApprovedPlanHash '<reviewed-sha256>'
# 完成卸载、清理、最后重启，补采手工证据后建立 final 记录并复核。
& "$skillPath\scripts\verify-clean.ps1" -Config $planPath -CaseDir $casePath -Phase final -ReviewFile (Join-Path $casePath 'review-record.json')
~~~

需要以基线差集判读服务/驱动异常时，附加 `-BaselineVerifyDir <基线 verify 结果目录或 results.json 路径>`，差集判读口径见 [pitfalls.md](pitfalls.md)。

只有普通程序、没有服务/驱动/Svchost 目标时可以只跑 `cleanup-residue.ps1`；它同样会处理任务、自启值与进程。省略 `pupPattern` 时发现扫描记 SKIP，复核退出码至少为 2（存在 FAIL/ERROR 时为 1），不能据此宣称全机无残留。

只有重启后删除获准时，正式清残留增加 -ScheduleLockedFiles。不要在执行行自动重新计算哈希传入，那会失去绑定已审阅文件的意义。

## 状态与恢复

每次运行创建唯一的 <stage>-<time>-<random>/（目录名即 `runId`），启动时原子写 `run-started.json`（`runId`、`pid`、`startedAt`、`planHash`、`stage`、`scriptPath`、`scriptSha256`、`skillVersion`——从技能目录 `.ops-client-managed` 读取版本，读不到记 `unknown`），`transcript.txt` 头部记录同样的脚本 SHA256 与技能版本。运行中每完成一个结果项（`Invoke-Checked` 或 `Add-Result`）就通过临时文件替换原子更新 `results.json`，中途 `completed=false`；`Finish-CaseRun` 收尾时才写 `completed=true` 及最终 `errors`/`skipped` 汇总。`results.json` 保留 `stage`/`dryRun`/`rebootRequired`/`verificationPhase`/`planHash`/`errors`/`skipped`/`results` 等全部字段，并记录 `completed`、`runId`、`skillVersion`、`scriptSha256`；`run-started.json` 只作启动参数快照，不随收尾更新。

**中断判读硬契约**：run 目录存在但没有 `results.json`，或 `results.json` 的 `completed != true`（含旧版目录没有 `completed` 字段且 `transcript.txt` 没有 `Results: ` 收尾行的情况），一律判定为**运行被中断/未完成**，必须先排查原因再决定是否幂等续跑，禁止只凭外层进程退出码 0 判成功（用 `powershell -Command "& script ...; exit $LASTEXITCODE"` 包装时，脚本内未捕获终止异常会使 `$LASTEXITCODE` 为空并导致 `exit 0`；调用本技能脚本统一用 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File <脚本>`）。公共函数 `Test-CaseRunCompleted <RunDir>` 实现同一判据。`results.json` 只读留存，禁止事后手工改写；需要更正记录时另写独立说明文件并在 `case-state.md` 引用。注册表备份和任务 XML 与该次运行放在一起，backup-index.txt 映射文件与目标。目录与文件只写 `deletion-inventory.txt`（路径、大小、时间；超过 5 万条截断），它不是恢复源。不覆盖前次记录。results.json 记录 verificationPhase；执行修改前和阶段结束时更新案件目录中的 last-mutation.json，写入失败阻止该次修改或完成判定。DryRun 不更新修改记录。

退出码：0 本阶段无错误/待办；1 ERROR/FAIL；2 SKIP/PENDING/需重启。DryRun 的 PASS 表示目标预检成功，不表示已删除。ERROR 阻止对应动作；其他独立目标可能已执行，必须按结果逐项续办。

脚本外的手工删除、手工注册表修改或自写辅助脚本变更后，必须调用 `scripts/register-manual-mutation.ps1 -CaseDir <case> -Reason '<变更原因>' [-TargetsSummary '<目标摘要>' ...] [-CaseId '<caseId>'] [-PlanHash '<hash>'] [-RebootRequired] [-HasPending]`（无既有 `last-mutation.json` 时 `-CaseId` 必填）。该脚本只原子更新 `last-mutation.json`（保留 `caseId`/`computer`/`userSid`/`planHash`，`stage` 记 `manual`、`lastChangeKind` 记 `manual`、写 `updatedAt`、`reason`、`targetsSummary`、`rebootRequired`、`hasPending`）并追加 `manual-mutations.jsonl`，**不改写任何 `results.json`**。登记后需重建 final `reviewContext`（`notBefore` 不早于新的 `last-mutation.updatedAt`）再复核。

三个状态文件的分工：

| 文件 | 关键字段 | 判读 |
| --- | --- | --- |
| results.json | stage、dryRun、completed、rebootRequired、verificationPhase、planHash、computer、userSid、errors、skipped、skillVersion、scriptSha256、reviewFileSha256、baselineVerifyFile、results[target/status/detail/time/...] | 每次运行一份；PENDING 只在重启后删除登记已核验时出现；reviewFileSha256/baselineVerifyFile 在对应参数传入时记录 |
| last-mutation.json | caseId、computer、userSid、stage、runId、planHash、lastChangeKind、updatedAt，以及手工登记时写入的 reason、targetsSummary、rebootRequired、hasPending（脚本侧 rebootRequired 与 PENDING 记在对应 results.json） | 存在时作为 final 复核时间下界与官方运行指针；缺失需在 case-state 说明手工处置 |
| case-state.md | 下表字段 | 跨重启的人工交接，不参与脚本判定 |

## 服务/驱动孤儿扫描与基线差集

`verify-clean.ps1` 枚举全部运行中的 `Win32_Service` 与 `Win32_SystemDriver`（`orphan:running-services-and-drivers`）：

- **判 FAIL（确认残留）**：服务/驱动的注册表键 `HKLM:\SYSTEM\CurrentControlSet\Services\<name>` 不存在；或解析出的二进制/ServiceDll（含两者均为空时回退的默认 `System32\drivers\<name>.sys`）文件在磁盘上不存在。
- **路径解析**：注册表 `ImagePath` 非空时优先使用（展开环境变量、去 `\??\`/`\\?\` 前缀、映射 `\SystemRoot`/`SystemRoot`/`System32`/`drivers` 相对路径与去引号参数）；注册表 `ImagePath` 为空时回退 CIM `PathName`；两者均空的 `Win32_SystemDriver` 检查系统默认 `System32\drivers\<name>.sys` 是否存在（存在则通过，不存在判 FAIL）。
- **svchost 托管服务与每用户服务**：二进制为 `svchost.exe` 时先查实例键根级或 `Parameters` 下 `ServiceDll`；实例无 `ServiceDll` 且服务名为 `<base>_<hex>`（如 `cbdhsvc_AB12C`）时回退同名前缀模板键 `<base>` 的根级 `ServiceDll` 或 `Parameters\ServiceDll`，再核对 DLL 文件存在性。正常内置驱动与正常每用户模板布局不判异常、不报 ERROR。
- **unknown 说明项**：经过全部回退仍无法解析路径的对象（或注册表读取报错项）不作为确认残留记 FAIL，而是以 `orphan:unknown-services-and-drivers` 条目 `status: INFO` 在 `results.json` 的 `detail` 与 `unknown` 数组中列出供人工判读（`INFO` 不计入 `errors` 也不计入 `skipped`）。CIM 枚举本身失败（查询异常）仍记 `orphan:running-services-and-drivers` `ERROR`（退出码 1）。
- **基线差集（`-BaselineVerifyDir`）**：传入基线 verify 结果目录（含 `results.json`）或 `results.json` 文件路径时，`orphan:running-services-and-drivers` 仅在存在**相对基线新增的确认异常（NEW problems）**时判 FAIL（退出码 1），基线已有的相同异常不重复判失败；同时额外输出 `orphan:baseline-new-problems`（`status: INFO`，`newProblems` 数组）并在 `results.json` 顶层记录 `baselineVerifyFile`。基线路径无效、文件损坏/非有效 JSON 或缺少孤儿检查条目时记 `ERROR`（退出码 1，`completed` 仍正常收尾为 `true`）。当 `orphan:running-services-and-drivers` 为 `PASS`、退出码为 0 但存在 `orphan:unknown-*`（INFO）条目时，控制台额外提示有若干未解析项需人工核查。

重启前维护案件目录内的 case-state.md：
~~~text
案件与运行身份：
所用技能版本与 SKILL.md / scripts/*.ps1 SHA256：
授权范围与保留软件：
当前阶段：
计划路径与已审阅 SHA256：
基线/本次结果目录及其 completed 状态：
手工变更登记记录（last-mutation.json / manual-mutations.jsonl）：
已完成目标：
ERROR / PENDING / SKIP 与未闭环线索：
重启原因：
下一步及验收条件：
~~~

复核中以下 manualChecks 名称固定：
browser-policies-extensions、shell-com-bho、injection-wmi-winsock、other-user-profiles、post-reboot-observation、preserved-software。

每轮 reviewContext 使用独立 id 和 phase。notBefore、reviewedAt 使用带 Z 或时区偏移的 ISO 8601，例如 2026-10-13T14:00:00+08:00；记录时间不能早于本轮起点（等于起点可接受），存在 last-mutation.json 时 final 记录还不能早于它，不能填未来时间。清理前 PASS 即使同名也不能沿用；外部卸载与最后重启后建立新的 final 批次。

evidence 使用案件内相对文件路径，可附 `#锚点` 指向文件内的 Markdown 标题（`#` 后的锚点不能为空）；文件必须存在且非空，不接受越界路径。例：`reports/browser-review.md#E07`（对应文件中存在 `## E07` 之类标题）。每项记录的 contextId、phase 必须与 reviewContext 一致。`verify-clean.ps1` 支持可选 `-ReviewMtimeToleranceSeconds <秒>`（默认 0），作用于证据文件 `LastWriteTime` 与 `reviewedAt` 的比较。

复核校验分三档：
- `PASS`/`FAIL`：`evidence` 必须是案件内非空相对路径文件（必填）；带 `#锚点` 时文件中必须存在对应的 Markdown 标题行（标题行为 1–6 个 `#` 后跟空白字符；去掉行首 `#` 序列、尾部以空白开头的闭合 `#` 序列及首尾空白后，与锚点**区分大小写**完全相等；普通正文行不算标题锚点）。证据文件 `LastWriteTime`（UTC）不得晚于 `reviewedAt`（允许 `-ReviewMtimeToleranceSeconds` 指定的秒级容差，默认容差 0）。通过校验的 `review:<name>` 条目在 `results.json` 中含 `detail`（含 mtime 与 sha256）、`evidenceSha256`、`evidenceMtime` 与 `reviewedAtIso`。
- `NA`（不适用）：仅限 `post-reboot-observation`，必须带非空 `reason`，`evidence` 可省略（提供时同样走上述证据完整性校验；无证据时 `results.json` 的 `evidenceSha256` 与 `evidenceMtime` 为空字符串）。仅当最近一轮修改本身和所引用的官方运行均无 `rebootRequired`、无 PENDING 项，且所引用的官方运行（有 `runId` 时取该目录，无 `runId` 时取最近一个非 DryRun 的 `cleanup-*`/`unprotect-*` 目录）存在 `results.json` 且判定为已完成（`completed=true`；旧版无该字段须有 `Results: ` 收尾行）时才允许；手工 marker 保留的官方 `runId` 若指向未完成/缺失的运行同样阻止 `NA`。通过后记为 `status: NA`，不计入 `skipped`，不导致退出码 2。`SKIP` 计入 `skipped` 并导致退出码至少为 2。
- `post-reboot-observation` 声明 `PASS`：当前系统 `LastBootUpTime` 必须晚于最后修改时间（有 `last-mutation.json` 时取其 `updatedAt`，无则取本轮 `notBefore` 下界），且 `reviewedAt` 不得早于 `LastBootUpTime`；不满足时该项记 SKIP。手工处置后必须重建 final 批次并保证 `reviewedAt` 反映真实完成回读时间。

缺少、重复、失效记录、无效时间、锚点不存在或时间不一致时，对应 `review:<name>` 条目显示 SKIP。`-ReviewFile` 不存在、无法解析、含未知字段或 `caseId`/`planHash` 与计划不符时记 `review-context` ERROR（退出码 1）；不传 `-ReviewFile` 时，`plan.json` 内嵌 `reviewContext` 缺失、phase 不符、`notBefore` 无效/在未来或 marker 身份不符记 `review-context` SKIP（退出码至少为 2）。证据内容真实性和实际采集时点仍由人或 agent 审阅，脚本只做形式与一致性校验。未取得某用户证据时保留 SKIP，不填猜测的 PASS。

备份与导出的保管：注册表备份用于逐项人工恢复，不导入整份 Services/Svchost 备份覆盖清理后其他变更。任务可依据 XML 恢复；删除的文件需依靠事前副本或其他备份。运行结果本身不证明可完整回滚。备份、导出、任务 XML 与证据副本默认保留；只有已归档到案件目录并验证哈希、确认不再需要回滚或留证，且获得用户明确授权时，才可按精确路径删除指定副本，并在报告或 case-state 记录删除项与理由。
