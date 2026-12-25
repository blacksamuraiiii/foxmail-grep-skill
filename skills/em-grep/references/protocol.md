# e-mobile 7 协议要点（脱敏）

本文件记录脚本依赖的客户端结构与协议常量，供维护时对照。所有地址、账号、目录名均不在仓库中出现，运行时自动发现。

## 客户端结构

- Electron 壳 + 泛微 e-mobile 7 前端 SPA。
- 本地数据根：`%APPDATA%\<客户端数据目录>`，内含：
  - `User Files\<主机目录>\*.json`：本地 JSON（设置、缓存、联系人搜索缓存、记住登录）；主机目录可能带 `https-` 前缀；
  - `sqlite3\em7.db`：明文 SQLite，`urls` 表记录登录过的服务器地址与 `lastLoginTime`。

## 本地 JSON 加密

- 文件是纯 hex 文本；
- **前 16 个 hex 字符按 ASCII 字节**作为 CTR IV，其余 hex 解码为密文；
- `local` 只读 `User Files/<主机目录>/<base_user_id>/`；`login.json` 跳过，`base.json` 只用于核对当前 token。
- `AES-256-CTR`，key = `sha256("weaveremobilepc")`（客户端 bundle 内常量，不是用户密钥）；
- 解密后多为 JSON；解密失败只输出固定标记，不输出原文；凭据文件（如 `login.json`）不由 `local` 读取。

## 服务器与 token

- 服务器地址只取客户端 `urls` 表最近登录记录；必须是 HTTPS；`--base` 只允许同主机覆盖。
- API 基址：`<scheme>://<host>/emp`（前端路由是 `/emweb`，接口前缀是 `/emp`）。
- `GET /emp/api/msg/gettoken?clienttype=pc&version=<客户端版本>`，头 `access_token` / `emaccesstk`；
  返回 `msg_token`、`msg_udid`、`msg_user_id`、`pc_api_ip`、`pc_port`、`pc_encrypt`、`msg_domain`。
- access_token 每次登录轮换；`errcode 42001` 表示已失效（他处登录）；`/emp/api/passport/alive` 仅作协议参考。
- HTTP 请求拒绝跟随重定向，避免把 token 转发到其他地址。

## IM：XMPP over WebSocket

- 连接地址来自 gettoken 响应；必须是 **WSS**（`pc_encrypt=1`）、端口 1–65535、且主机是登录服务器或私有地址；
- SASL `SCRAM-SHA-1`：
  - authcid = `{uid}|{udid}`，密码 = 明文 `msg_token`；
  - salt 变换：`base64decode(salt) + b"\x00\x00\x00\x01"`（salt‖INT32BE(1)），标准 PBKDF2；该后缀是手写 PBKDF2 首块所需，不是重复拼接；
  - 客户端 nonce 由脚本随机生成；服务端 nonce 必须延长客户端 nonce；
  - 迭代次数须在 1–1,000,000；
  - 必须校验服务端最终签名（`v=`），校验失败即断开；
- JID：`{uid}|{udid}@weaver/pc`；绑定资源 `pc`；绑定响应须为结果且含 `<jid>`。
- 连接失败时关闭 socket；不发送任何消息，只发 presence 以建立查询会话（会有在线/互踢副作用）。

## 查询

- 会话列表：`<iq ... xmlns="http://weaver.com.cn/getConversation">`，query JSON `{pageSize, lasttime, groupTop}`。
- 历史：`xmlns="http://weaver.com.cn/history/search"`，query JSON：
  - `targetType`：1=用户，2=群组；
  - `lastTime` 游标：返回该时间之前的消息；脚本按本批最早 `sendTime` 继续翻页，并检测游标无进展；
  - 服务端日期参数不稳定，日期区间在客户端本地过滤（结束日为次日零点排他）。
- 全局搜索：`xmlns="http://weaver.com.cn/chat/search"`。
- 消息详情：HTTP `POST /emp/api/msg/get`，body `{"msgids": [...]}`；不建立 IM 连接。
- IQ 查询里的 JSON 做 XML 转义；响应必须匹配确切 IQ id、排除 error stanza，并解析 `<query>` 负载。

## token 获取（CDP）

- 客户端用 `--remote-debugging-port=<port>` 启动并已登录后，`http://127.0.0.1:<port>/json` 列出页面；
- 只接受：调试端口在 `127.0.0.1`、页面 URL 的 scheme 为 `https`、主机与端口等于登录服务器；
- 在页面里执行 `location.origin` 再次核对来源，再读 `localStorage.getItem("nc-current-info")` 的 `currentUser.access_token`；
- 提供的 token（CDP 或 token 文件）必须与客户端本地 `base.json` 记录的当前 `access_token` 一致，
  否则停止——这绑定的是“当前客户端登录的本人账号”；
- 取不到时用 `--token-file`（token 文件是明文，放用户目录，不进仓库/反馈）。

## OA 内部邮件接口（只读，经 OA `/api/email`）

OA 邮件不是邮件服务器 POP3/IMAP，而是泛微 e-cology 的 `email` 应用模块（SPA 路由 `/spa/email/static/index.html`）。
以下接口均经实测（HTTPS，TLS 校验，拒绝一切 3xx 重定向）。

### OA 源站与鉴权

- **源站发现**：`GET <em_base>/api/passport/getinit?client_type=1`（`client_type` 取 `1`=Electron PC、`4`=Web，字符串 `pc` 会报参数错误），
  带常规 `access_token` / `emaccesstk` 头；返回 JSON `errcode=0`，`sys_info[].sysurl` 即 OA 源站地址。
  脚本只取其 `https://host[:port]` 源站部分；`--oa-base` 仅允许同主机同端口覆盖。
- **OA 请求鉴权头**：直接对 OA 源站请求时带 `emheadercode: <e-mobile access_token>` 与 `userheaderuserid: <base_user_id>`，
  e-cology 接口据此识别本人登录身份（同时接受只带这两个头，无需 OA 浏览器 Cookie）。凭证永不发往 `sysurl` 以外的源站或白名单外路径。

### 只读端点与参数

| 端点 | 方法 | 关键参数 | 返回与实测行为 |
|---|---|---|---|
| `/api/email/list/allList` | GET | `folderid`（收件箱 `0`、已发 `-1`、草稿 `-2`、已删 `-3`）、`current`（页码从 1 起）、可选 `subject`（服务端主题过滤）、`from` | `tableBean.datas` 行数组（每页固定 10 条，`pageSize` 参数被服务端忽略）、`total`、`totalPage`（实测返回 `0`）、`current`；翻页按 `current` 递增到空批次或累计达 `total`；行含 `id`、`subject`、`senddate`（`YYYY-MM-DD HH:MM:SS`）、`sendfromSpan.realName/title/showName`、`status`（`0`=未读、`1`=已读）、`hasAttachment` |
| `/api/email/export/eml` | GET | `mailIds=<邮件ID>`（注意复数参数名 `mailIds`） | 返回 `status:"1"` 与 `downloadUrl`（形如 `/weaver/weaver.email.FileDownloadLocation?download=1&downfiletype=eml&mailId=<ID>`） |
| `/weaver/weaver.email.FileDownloadLocation` | GET | 直接使用上一接口返回的 `downloadUrl`（必须校验同源且路径精确等于该路径） | 返回完整 RFC822 `.eml` 字节（含正文 HTML/plain 与全部附件二进制），用标准库 `email` 解析即可同时拿到正文与附件 |
| `/api/portal/emailmenu/unreadCount` | GET | 无 | 返回 `inboxUnreadCount` 等计数（只读） |

### 已读状态红线（关键实测）

- `GET /api/email/view/mailView?mailId=<ID>` 与 `/api/email/view/mailContentView?mailId=<ID>`：**对未读邮件调用后会把该邮件标为已读**（实测收件箱 `inboxUnreadCount` 由 10 降到 9），因此脚本白名单**排除这两个端点**；`mailView`/`mailContentView` 所需的 `setReadStatus` 属于写接口，同样排除。
- `/api/email/export/eml` + `FileDownloadLocation` 下载 `.eml`：**对未读邮件实测前后 `inboxUnreadCount` 不变、行 `flagSpan.labelId` 保持「未读」**，正文（`mailContent` 接口返回的是 Base64 字符串，`export/eml` 则直接给 MIME）与附件一次取全。脚本优先且仅用此通道读全文与附件。
- `mailContentView` 返回的 `mailContent` 是 Base64 编码 HTML（本工具不使用该接口，记录仅作协议参考）。

### EML 解析注意

- 邮件头 Subject/From 可能是 RFC2047 编码字（`=?UTF-8?B?...?=`），需用 `email.header.decode_header` 解码；OA 内部发件人地址可能形如 `<User_...>` / `<Department_...>` 或部门名。
- 正文取首个 `text/plain`，否则取 `text/html` 去标签（先去 `<script>`/`<style>`）并 `html.unescape`；附件按 `Content-Disposition: attachment` 或文件名提取并 `get_payload(decode=True)` 解码二进制。

## 只读边界

- 只调用查询接口（会话、历史、搜索、消息详情、本地文件读取）；
- 不发送消息、不修改已读状态、不上传任何内容、不注入或修改客户端；
- 仅当用户显式给客户端开启调试端口时，才通过该端口的公开调试接口读取 `localStorage`，不附加调试器、不 hook 进程；
- 与桌面客户端使用同一 `udid+resource`，连接期间桌面端会被挤下线，查询结束即断开（presence 会改变在线状态）。