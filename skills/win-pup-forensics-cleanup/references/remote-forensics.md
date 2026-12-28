# 远程只读取证

目标机不能在本机运行采集器（只有 PowerShell 2.0、没有交互桌面、只有网络可达）时，可从分析机经远程通道读取证据。本文件规定经 SMB/远程注册表/SCM 远程读取时取什么、怎么判定、哪些面覆盖不到，并在末节规定仅 VNC 可达时在目标机本地执行取证/清单脚本与回传的纪律；远程通道的建立、凭据、凭据复用与收尾归 `win-remote` 技能。

## 适用与分工

- 适用：目标只开 SMB 445、远程注册表可用，或只能经 SCM 命名管道引导只读命令；WinRM 场景按 `win-remote` 的通道选择，采集内容仍按本文件；仅 VNC 可达或 WinRM 认证被策略拒绝时的目标机本地脚本执行与回传见末节。
- 通道建立、凭据、免密、VNC 接入与持久命令桥归 `win-remote`（通道失败先回 `win-remote` 排查）；本文件只写目标机本地执行所需的最小身份/提权前提与环境纪律，不展开 VNC 操作步骤。
- 本文件主体是只读取证，不在目标上删除、改配置或安装软件；「VNC 可达时的本地执行与回传约束」中涉及清单脚本的条款只规定处置阶段的执行纪律，实际写操作仍必须另行走清单与授权。

## 通道与前提

| 通道 | 用途 | 前提与判据 |
| --- | --- | --- |
| SMB 管理共享 `\\<主机>\C$` | 读目录清单、任务 XML、hosts、浏览器库副本、卸载器与程序文件 | 445 可达；**先建立已认证的 IPC$ 会话**：`net use \\<主机>\IPC$ /user:<账号> *`（密码交互输入、不回显）或 `win-remote` 的 `connect()`；该会话登录会话级、跨进程生效；账号对目标有管理员权限；`C$` 可列出目录即通 |
| 远程注册表 `\\<主机>\HKLM`、`\\<主机>\HKU` | 读卸载项、服务/驱动、自启、Winlogon/AppInit/IFEO、IE、BHO、右键、叠加、PendingFileRenameOperations | RemoteRegistry 服务运行（常被设为 `Start=4`）；**同一登录会话已有认证 IPC$ 会话**；`winreg.ConnectRegistry` 只证明惰性连接，必须 `OpenKey` 能打开 `SOFTWARE` 根并读到值才算通 |
| SCM 命名管道 `\pipe\svcctl`（常规走 445） | 引导一次性只读命令并取回文本（例如 `tasklist`、`reg query`、`sc query`） | 能创建并启动临时服务；启动返回 1053 属正常，等 `.done` 文件再删除服务。SCMR 也有 `ncacn_ip_tcp`（135）形态，135 是否可用不等于 SCM 能用；按应用层应答判通道 |

IPC$ 会话是 `winreg`、`reg.exe \\<主机>`、`sc.exe \\<主机>` 的共同认证前提。它只对当前登录会话有效，换用户/换会话/重登录后要重新建立；收尾用 `net use \\<主机>\IPC$ /delete` 撤销自己建立的会话，不要删除别人的。

SCM 引导的临时服务映像用 `cmd.exe /c powershell.exe -NoProfile -ExecutionPolicy Bypass -File <脚本>`；不要直接把 `powershell.exe` 当服务映像（起不来）。`StartService` 返回 1053 属正常，用脚本写出的 `.done` 文件判定完成后再删除服务。服务里 `cmd` 直接重定向 `tasklist`/`netstat` 可能得到 0 字节，改用 PowerShell 捕获；0 字节不等于命令未执行。

`HKU\<SID>` 与 HKCU 等价，但只对已加载的用户配置单元有效。未登录用户的 hive 不在 HKU 下，需显式 `reg load` 或在用户下次登录后补采；没有加载就读不到，不能据此判定该用户没有相应配置。

远程注册表读取时，`WOW6432Node` 用显式路径枚举，不依赖 `KEY_WOW64_32KEY` 的远程重定向。`winreg.OpenKey` 的访问掩码必须包含 `KEY_READ`（`KEY_READ | KEY_WOW64_64KEY` / `KEY_READ | KEY_WOW64_32KEY`）；只给视图标志时 `OpenKey` 抛 `[WinError 5] 拒绝访问`，代码把异常吞掉就表现为“读不到任何值”。

## 认证未建立与认证后被拒

先区分两种拒绝，不要混成一条：

- **没有已认证会话**：`winreg` 使用当前登录令牌，不读取凭据管理器里的密码；没有 IPC$ 会话时，即使 `winreg.ConnectRegistry(host, ...)` 返回成功（它是惰性的），`OpenKey` 也会全部 `[WinError 5]`，连 `HKLM\SOFTWARE` 根都打不开。表现为所有注册面同时拒绝、卸载项与 Pending 在摘要中标为不可用/不完整（不要按 0 条判读）。处理：先 `net use \\<主机>\IPC$ /user:<账号> *` 或 `win-remote` 的 `connect()`，确认 `net use` 能看到 `\\<主机>\IPC$` 再重跑。
- **认证成功但被拒**：`net use` 通过、`C$` 可列，仍拒绝写入或拒绝部分读取，同一账号在目标本机登录正常。常见候选是远程 UAC 令牌过滤（Remote UAC），也可能是目标 ACL、组策略或安全软件；先按本机登录、共享列目录、具体键/路径最小复现逐项排除，不要直接归因。候选出路：
  1. 在目标本机把该本地账号加入管理员并设置 `LocalAccountTokenFilterPolicy=1`；这是全局安全设置，需 IT 同意并记录原值。
  2. 改用内置 Administrator（不受该过滤影响）。
  3. 开 WinRM 走另一条通道。

不要反复重试密码。处置结束后恢复临时改动的设置，并在报告里列出恢复命令。

## 采集步骤

1. 建立并记录通道与会话：先确认 SMB 445、RemoteRegistry 状态，再建立已认证 IPC$ 会话（`net use \\<主机>\IPC$ /user:<账号> *` 或 `win-remote` 的 `connect()`）；记录通道、账号、会话建立时间与撤销方式。报告写“经 IPC$ 会话 + 账号 <账号>”，真实主机/地址占位化。
2. 注册表面：按本技能采集器的类别逐项读取（卸载项、服务/驱动、svchost 组、自启与 StartupApproved、Winlogon/AppInit/IFEO、IE 主页/SearchScopes、BHO/右键/叠加、PendingFileRenameOperations）。
3. 文件面：任务 XML、hosts、程序目录与数据目录清单（大小/时间）、浏览器库副本。目录清单按需限定根目录与深度，先记录总量再展开；不要在远程共享上做全盘递归。
4. 运行面：经 SCM 引导 `tasklist`/`sc query`/`reg query` 取当前进程与服务状态；输出写到临时文件再经 SMB 取回。0 字节输出不等于命令未执行——先确认服务映像与退出码。
5. 证据落盘：取回的文件复制到案件目录并计算 SHA256；注册表读取结果直接写 JSON/文本并记录读取时间。远程实时读取的结果不是唯一留档。
6. 覆盖状态：每个面记录 `ok` / `partial` / `unavailable`。网络中断、权限拒绝、RemoteRegistry 不可用都写 `unavailable` 或 `partial`，不能把空结果当“没有”。

## 覆盖矩阵

| 证据面 | 远程可读 | 说明 |
| --- | --- | --- |
| 卸载项（HKLM 64/32、各用户） | 是 | 需对应 hive 已加载；`HKU\<SID>` 等价 HKCU |
| 服务、驱动、svchost 私有组 | 是（注册表配置） | 是注册配置，不等于当前已加载；运行状态另经 SCM/WMI 取 |
| 自启值、StartupApproved | 是 | 含用户级；未加载用户读不到 |
| Winlogon、AppInit、IFEO | 是 | 两个注册视图都要读 |
| IE 主页、SearchScopes | 是 | 用户级、机器级与 32 位视图分别读 |
| BHO、右键扩展、图标叠加 | 是 | 需解析被引用 CLSID，不做 Classes 全树递归 |
| 计划任务（命令/参数/作者） | 是（SMB 读 `System32\Tasks` XML） | 不依赖 `Get-ScheduledTask`，可在 PS 2.0 目标使用；XML 未写 `<Enabled>` 时 `enabled` 为 null，表示未声明，按默认启用处理，不要当禁用 |
| 相关目录逐文件清单 | 是（SMB） | 受共享权限与网络稳定性影响；每个目录记 `ok`/`missing`/`unreadable`/`unreachable`，清单可能截断；不可读/不可达不是“目录被删” |
| PendingFileRenameOperations | 是 | 只读；不要为“看效果”而写 |
| hosts | 是（SMB） | 计算 SHA256、大小、修改时间与有效行数 |
| 进程清单 | 有限 | 只能经 SCM 引导 `tasklist` 或远程 `tasklist`；不是内存取证，不能枚举句柄、模块与命令行全量 |
| 已加载驱动/过滤驱动 | 有限 | 注册表只给配置；加载状态需 `fltmc`/WMI 或 SCM 引导命令 |
| 事件日志增量 | 否（常规范围） | 只能完整导出 evtx 后离线分析，不能做可靠增量；导出前记录日志大小与时间 |
| 内存、句柄、注册表事务 | 否 | 不在本技能范围 |
| 浏览器历史/下载 | 有限 | 复制库文件后离线读；运行中的库要处理 WAL，单复制主文件可能不完整 |

## 快照脚本的远程用法

`scripts/snapshot-pup-state.py --host <主机>` 读取远程注册表、任务 XML 与目录清单（走管理共享），用于清理前后对照；分析机需要 Python 3 与 `winreg`。限制：

- `--host` 不会自己建立认证会话；先按上文建立 IPC$ 会话（`net use` 或 `win-remote connect()`）。没有会话时远程注册面会全部 `WinError 5`，脚本会在 stderr 与 `meta.errors` 给出提示，摘要表不再把该面写成 0。
- 进程清单只在本机采集；远程快照把 `processes` 标为 `unavailable`，差异脚本不会把“没采到”当成“进程消失”。目录和顶层目录逐目录判定：可读目录的确认删除照常计入，只有未采集、截断、不可读/不可达或覆盖未知的目录不计入；其他面按面判定，任一侧非 `ok` 时只列为“不可判定”。只有远程快照的进程面两侧同为 `unavailable` 按设计性不可比处理，其余面两侧都 `unavailable` 仍记覆盖缺口并退 2。
- RemoteRegistry 未运行时注册表面会记 `unavailable`；先按 `win-remote` 的方式临时启动，采集后恢复原启动类型。
- 远程目录路径按 `C:\...` 映射到 `\\<主机>\C$\...`；其他盘符用 `--system-drive` 指定系统盘，数据盘按 UNC 直接传 `--dir`。
- 大目录加 `--max-files` 限制；截断会在快照里记 `truncated`，差异报告把该目录的变化标为不可判定，不计入删除与释放空间。

## 收尾

- 记录本次临时开启的通道与配置（RemoteRegistry 启动类型、防火墙、RDP、`LocalAccountTokenFilterPolicy`），处置结束后恢复，并在报告“对目标系统的配置改动与恢复命令”一节列出。
- 远程读取到的凭据、Cookie、浏览器库按敏感证据保管；报告占位化，不写真实账号与内网地址。
- 远程只读不等于证据完整。报告只能声明“在已读取的远程面内未发现”，不能声明全机无残留。

## VNC 可达时的本地执行与回传约束

适用：目标机只有 VNC 可达（SMB/WinRM 不可达，或 WinRM 能握手但 Negotiate 认证被域策略/账户策略拒绝——客户端报“拒绝访问”且服务端不支持 Basic 时不要反复猜密码）。通道建立与持久命令桥归 `win-remote`（优先用其 VNC 一次性引导建立的持久 PowerShell 命令桥；未用桥接而手工 VNC 驱动控制台时，遵守本节全部条款）。本节只规定取证/清单脚本在目标机本地执行与回传时的纪律；只读取证仍不改系统，处置必须走清单与授权。

- **用户级身份必须匹配**：`unprotect.ps1`、`cleanup-residue.ps1`、`verify-clean.ps1` 校验运行者 SID 等于 `plan.userSid`，`Assert-Admin` 还要求当前进程是管理员角色且为 64 位 PowerShell（见 [清单格式](plan-format.md)）。目标机只有 VNC 时，用当前登录用户的**已提权交互式 PowerShell** 运行（提权命令：`Win+R` → `powershell` → `Ctrl+Shift+Enter`，内置 Administrator 通常自动提权；标题「管理员: Windows PowerShell」）。运行处置前先执行 `whoami /user` 核对 SID 与 `plan.userSid` 一致；若 UAC 弹出要求输入**其他管理员账号**凭据，该窗口的 SID 会换成别的账号，**不要在该窗口执行处置脚本**（应先切回目标用户身份）。不要用 SYSTEM 任务执行：SYSTEM 的 SID 是 `S-1-5-18`（不匹配清单格式），且 `HKCU` 与 `APPDATA` 指向系统配置而非目标用户。
- **VNC/受限策略下官方脚本用子进程执行**：`SKILL.md` 与 `plan-format.md` 的 `&` 示例以执行策略允许为前提。目标机默认 `ExecutionPolicy=Restricted` 时会拒绝在当前会话里 `& script.ps1`（报“因为在此系统上禁止运行脚本”）。本技能脚本以 `exit` 结束脚本自身并设置退出码；经 VNC/远端引导在目标机执行脚本时，统一用子进程 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File <脚本>` 启动（外层分批引导同样用该形式，不在提示符里直接 `&` 批次脚本），既能绕过会话 Restricted 限制，又便于用 `$LASTEXITCODE` 或 `Start-Process -PassThru` 干净取得每次执行结果。注意 PowerShell 语句以 `;` 分隔时，前一条报错后后续语句仍会继续执行（会出现“主脚本没跑、后续上传语句照跑”的假象），所以**主脚本的退出码与产出文件必须先核验，再上传**。
- **路径不写死中文到 `.ps1` 源码**：`.ps1` 保存为纯 ASCII。中文目录匹配正则用 `.NET` 正则 `\uXXXX` 转义（BOM-less UTF-8 中的汉字会被 PS 5.1 按 GBK 误读导致字符串未闭合解析报错）；含中文的本地路径从参数、环境变量或现场枚举取得。脚本内不得使用 `Add-Type` 调 ntdll P/Invoke 做解压（改在分析机本地解压）。

### 火绒与金山毒霸的拦截判据（不关闭防护，按规则放行或规避误命中）

- **火绒静默删 `.ps1` 文件（无弹窗）**：在确认脚本文件已成功写入磁盘的前提下，若几秒内 `Test-Path` 为 False 即视为被删，不要反复换名重写同一内容。实测被静默删除的脚本均含以下特征（相关观察，未定位到具体检测规则）：① 脚本内 `Add-Type` 声明 ntdll P/Invoke；② 脚本文件内组合「下载并启动子进程执行 + HTTP POST/`WebClient.UploadFile` 上传」。规避写法：目标机落地的采集/处置脚本**只做纯本地文件/注册表操作并输出到本地目录**；下载（`Invoke-WebRequest <url> -OutFile <path>`）与上传（`Invoke-WebRequest -Method Post -InFile <path>`）放在**交互式提示符命令行**里执行（或交由 `win-remote` 持久命令桥下发执行脚本、由桥接通道回传结果）。处置脚本内部 `Start-Process` 调子脚本用 `-NoNewWindow -PassThru -Wait -RedirectStandardOutput/-RedirectStandardError` 取输出，并用 `$p.ExitCode` 取退出码，不用 `-WindowStyle Hidden` 组合下载上传。
- **金山毒霸「发现可疑PowerShell脚本试图运行 — 利用Powershell执行下载」弹窗**：交互式 PowerShell 执行 `(New-Object Net.WebClient).DownloadFile(url, dst)` 在本现场实测版本中触发该拦截框并**挂起 PowerShell 进程**（弹窗默认高亮按钮为「阻止并关闭」），外部表现是“命令已粘贴但服务端收不到请求、进程不返回”。处置：截图确认弹窗后，点弹窗「更多操作 ▼」→「允许本次操作」放行本次已审阅的下载；禁止点默认的「阻止并关闭」，也不去关闭杀毒软件。预防：交互下载优先用 `Invoke-WebRequest <url> -OutFile <path> -UseBasicParsing`（仅代表本现场实测版本与策略不触发该弹窗，换版本或策略仍可能拦截），避免用 `WebClient.DownloadFile`；本现场 `Invoke-WebRequest` 的 POST 上传未触发该弹窗（同样受版本/策略变化影响）。
- **现场有人办公时禁止盲注键盘**：目标用户正在插拔手机、开文件夹或浏览网页时，多窗口重叠会导致坐标点击落到别的窗口（点任务栏图标还会触发最小化开关切换）。一次引导输入后在提示符上确认文字完整再回车，回车后靠回传文件与 HTTP 服务端日志判进度，不反复截图粘贴。需要多次命令时使用 `win-remote` 的持久命令桥；**首次远端使用该命令桥**先 `--ping` 确认代理开始轮询，再用只读短命令（如 `whoami`、打印当前用户 SID）核验执行身份、退出码透传与回传正常后，再下发取证或处置任务。

### 配套分析机离线辅助脚本（纯标准库、只读，已在分析机实测）

目标机落地的脚本保持纯本地操作以避开杀软特征；以下分析步骤统一在分析机对取回的文件运行：

- **`scripts/prefetch-mam-extract.py --input-dir <pf目录> --out-dir <输出目录> [--vol-map "\VOLUME{GUID}=C:"]`**：解压 `MAM`（调分析机 `ntdll` 的 XPRESS Huffman 解压接口，不在目标机跑 `Add-Type`）并输出 `prefetch-paths.txt` / `.json`（文本末尾含 `SUMMARY files=N decode_failed=M`）。对无名字的 `SETUP.EXE-*.pf` 可用它反查安装包真实解压来源目录；文件名不含路径的条目（如只有 `UNINSTALL.EXE`）需结合版本资源或相邻完整路径交叉判读。**退出码**：`0` = 全部解码/读取成功；`1` = 输入目录不存在或参数错误；`2` = 至少一个 `MAM` 解码失败（短头、非 `0x04` 格式号、长度异常或解压接口报错），此时逐文件看 `decode=` 字段，失败文件不能当成“没有路径”。
- **`scripts/audit-pending-reboot.py --plans plan1.json plan-ks.json (--results-dir <回传解包目录> | --pending-list <路径清单.txt> [或两者同给]) [--forbid-substring "wps office"] --out <审计报告.txt> [--list-out <去重清单.txt>]`**：重启前必跑的 PENDING 越界闸门。`--results-dir` 递归读取所有 `results.json` 中 `status == 'PENDING'` 的 `target`；`--pending-list` 读外部每行一条的待删源路径文本（如从注册表导出 `PendingFileRenameOperations` 源路径后逐行整理；本脚本不直接读注册表）。路径经 `ntpath.normpath` 消解 `..` 防前缀逃逸，自动剥 `\??\` 前缀。**退出码**：`0` 且 `VERDICT = PASS`（输入文件确实存在且读到过 `results.json`，只是 PENDING 为 0 条也属有效 PASS）才可把重启安排交给用户；`1` = 出现 `OUTSIDE`（不在任何声明计划根内）或 `FORBIDDEN`（目标本身是 Windows/System32/SysWOW64 目录或含 `windowsapps`、命中 `--forbid-substring`），必须先查清来源；`2` = 输入/参数错误（两个来源都没给、`--results-dir` 不存在或其下没有任何 `results.json`、`--pending-list` 文件不存在，或计划根为空/非绝对路径/盘符根/Windows、Program Files、ProgramData、Users 等宽泛系统根目录）——**返回 2 也是闸门未通过，绝不能当成 0 越界放行**。正常声明在计划内的 `C:\Windows\Temp\<已批准子目录>` 不会被内置规则误伤，业务保留软件目录用 `--forbid-substring` 显式保护。
- **`scripts/browser-downloads-extract.py --db <History路径> [--db <另一库>] [--url-filter "下载正则"] --out-dir <输出目录>`**：提取下载直链/跳转链 URL、来源页与过滤后的访问记录。脚本依次复制主库与 `-wal`/`-shm` 到临时目录（非原子快照；浏览器仍在写库时应先取一致性快照再跑，否则按覆盖不完整看待）。下载链 `url` 取按 `chain_index`（无该列时按 `rowid`）排序后的首条 URL（最初请求直链；无链表时回退旧库 `downloads.url` 列），完整跳转链另存 `url_chain` 数组并在文本报告 `chain=` 字段展示；旧 schema 个别非关键列缺失时保留能解析的数据并记入 `warnings`（不影响退出码 0）；若 `urls` 表查询执行异常（如库页损坏）则记为 `urls-query-error`，已解析的 `downloads` 仍写入报告但返回覆盖不完整。**退出码**：`0` = 所有库解析成功（可选列缺失见 `warnings`）；`1` = 参数用法错误、`--url-filter` 正则非法或输出写入失败；`2` = 覆盖不完整（库文件不存在 `missing-file`、非标准/私有加密头 `non-standard-sqlite`、下载表解析失败 `parse-error` 或访问记录查询异常 `urls-query-error`），必须换 `Zone.Identifier`、备份库或其他来源证据补证，不能把该项写成“无下载记录”。

### VNC/远程执行自身的操作边界（清单脚本必读）

- **`processes` 严禁填共享宿主或系统关键进程路径**：`Stop-PlannedProcess` 按 `ExecutablePath` 精确相等终止**所有**匹配进程。`processes.path` 严禁填 `svchost.exe`（含 `System32` 与 `SysWOW64` 下的）或 `lsass.exe` 等系统关键进程——填入 `svchost.exe` 会杀掉全机大量系统服务宿主导致系统崩溃/蓝屏。svchost 寄生服务只通过 `services`（按服务名 `sc stop/disable/delete`）处理；`srvhost.exe` 等流氓自己在目录里命名的程序可按精确路径列入 `processes`。
- **内核保护驱动与杀软分族处理**：流氓软件的自定义保护驱动（`Start=4` 禁用 + `sc delete` 标记删除）由 `unprotect.ps1` 按精确 `ImagePath` 处理，`sc stop` 对不可在线停的驱动返回 1052 由脚本接受并置 `rebootRequired`。**杀毒软件（带 Boot/System 自保护驱动）与多条 PUP 不要塞进一个超大清理计划**：分独立 plan 批次执行，批次间核对 `results.json` 的 ERROR 与 PENDING；受自保护进程 `Stop-Process` 拒绝访问是预期现象，服务与驱动已禁用后交重启释放，不反复强杀。
- **多轮目录删除与 PENDING 计数**：`cleanup-residue.ps1` 的 `-ScheduleLockedFiles`（`unprotect.ps1`、`verify-clean.ps1` 没有该参数）会把仍锁住的文件与目录写入 `PendingFileRenameOperations`（写入后脚本先回读比较一致才记 PENDING）。文件在重启前仍在磁盘上，重启前运行 `verify-clean.ps1` 会对仍存在的路径与 `pending-reboot-deletions` 如实判 FAIL（退出码 1），这是重启前预期状态而非 PENDING 登记失败；判读以 `results.json` 的 PENDING 与注册表回读为准，重启后再做 final 复核。**重启前必须离线审计一遍**声明计划 `paths` 与最终 PENDING 列表的包含关系（可用上面的 `audit-pending-reboot.py`，只有退出码 0 且 `VERDICT = PASS` 才算通过），确认 PENDING 全部落在已批准的目标目录树内、无 Windows 系统目录/业务软件/用户桌面路径后，再交用户安排重启。

