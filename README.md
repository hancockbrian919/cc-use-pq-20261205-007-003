# 展区 DNS 解析台

展览访客与工作人员可使用同一个服务名称，但从各自分区取得符合权限的地址。网络管理员为每个解析台签发有明确生效时间的服务目录。会场值班员可以先预置和预览，再凭当前版本确认切换。解析台仅回答本机配置的展区名称，没有递归或上游转发。

## 本机运行

需要 Node.js 22.23.4 与 npm 10.9.9。使用 Node 内置的 SQLite、密码库和 socket 模块。UDP 和 TCP 监听共享同一回环端口。监听器由运维配置到一个固定分区，查询自身不能切换分区。两个监听器都在回环地址时，同一个本机账户可以选择端口。实际接入应由部署方根据网络隔离将每个分区送入对应监听器。

```sh
npm test
npm run build
npm run acceptance
npm run delegation-acceptance
```

业务验收生成两座合成解析台的 Ed25519 签名及临时数据库，通过真实 DNS 查询比较两个分区，办理版本切换、重启、退场、预览和事后对账。端口使用关闭时可回收的随机本机端口。委派验收则用根密钥与三个独立小组密钥，实际办理授权、子目录发布、后缀缩小、撤销与在缩小后范围内重新取得授权，并用同一客户端的多次真实 DNS 查询核对根保留名、缩权后失效名、从未发布名和其他展区仍在服务的名字。

## 策略文件

每个解析台的 SQLite 文件在首次打开时绑定解析台名与 Ed25519 公钥指纹。公钥使用 PEM，签发私钥应在管理端保护。策略 `version` 为 1，`station` 对应解析台名，`serial` 为正整数，`notBefore` 和 `notAfter` 为 UTC 毫秒。有效期至多十四天。时间窗口包含起点，排除终点。

`profiles` 至多 32 项。每项含 `id` 与 `zones`。一个分区允许的后缀位于 `event.test`，后缀边界按完整标签匹配。`records` 每项指定 `name`、`profile`、`ttl`、`startsAt`、`endsAt` 和 `addresses`。记录的窗口须在策略窗口内，名称须属于其分区。每个分区同名至多一条记录，每条可有 1 至 24 个 IPv4 地址，TTL 为 1 至 300 秒。相同名称允许在两个授权分区取得不同地址。签发会归一化列表顺序后签名，输出由 `document` 和 `signature` 构成。

```json
{
  "version": 1,
  "station": "gallery",
  "serial": 1,
  "notBefore": 1796500000000,
  "notAfter": 1796503600000,
  "profiles": [{"id":"visitor","zones":["public.event.test"]}],
  "records": [
    {"name":"schedule.public.event.test","profile":"visitor","ttl":30,
     "startsAt":1796500000000,"endsAt":1796503600000,"addresses":["192.0.2.8"]}
  ]
}
```

使用自己的演练时间和机构生成的 Ed25519 密钥。签发输出可保存为文件。控制命令使用本地文件访问权限，可以在监听程序继续服务时调用。

```sh
node ops/cli.js sign --input policy.json --private-key signer-private.pem > signed.json
node ops/cli.js stage --database gallery.sqlite --station gallery --public-key signer-public.pem --input signed.json
node ops/cli.js activate --database gallery.sqlite --station gallery --public-key signer-public.pem --serial 1 --expects none
node ops/cli.js serve --database gallery.sqlite --station gallery --public-key signer-public.pem --listen visitor:8053
node ops/cli.js query --port 8053 --name schedule.public.event.test
```

## 有边界的后缀委派

中央不必为每个小组合并整份目录。根策略可携带至多 16 条 `delegations`，每条把小组 Ed25519 公钥（SPKI base64）、小组标识 `group`、单一分区 `profile`、若干后缀 `zones` 以及独立有效窗口绑定，由根私钥随根策略一起签名。同一分区内的授权后缀不得重叠（共享入口只能分别授给不同分区），后缀必须位于该分区已声明的后缀内，授权窗口必须落在根策略窗口内。根策略自己管理的记录名对小组保留：即使名称落在授权后缀内，子策略也不能签发同名记录。

小组用自己的私钥执行 `sign-sub` 签发子策略。子策略通过 `grantSerial` 钉到具体授权，记录名只能落在该授权当前的后缀内，记录与策略窗口都不得越过授权窗口和根窗口。解析台在暂存、切换和每次查询时都对照**当前生效根策略**重新校验这条绑定，因此续签、撤销或父范围缩小后，晚到或序号更高的子版本都无法恢复已收回的名字。

```sh
node ops/cli.js sign-sub --input group-policy.json --private-key group-private.pem > group-signed.json
node ops/cli.js stage-sub --database gallery.sqlite --station gallery --public-key signer-public.pem --input group-signed.json
node ops/cli.js activate-sub --database gallery.sqlite --station gallery --public-key signer-public.pem --grant 7 --serial 1 --expects none
node ops/cli.js withdraw-sub --database gallery.sqlite --station gallery --public-key signer-public.pem --grant 7 --serial 1 --reason operator-stop
node ops/cli.js delegations --database gallery.sqlite --station gallery --public-key signer-public.pem
node ops/cli.js sub-revision --database gallery.sqlite --station gallery --public-key signer-public.pem --grant 7 --serial 1
node ops/cli.js delegation-changes --database gallery.sqlite --station gallery --public-key signer-public.pem --after 0 --limit 50
```

根策略每次切换都会持久化当时的授权快照，并把所有活动与候选子策略重新绑定到新范围：授权被删除时子目录标记 `delegation-revoked`，后缀缩小导致名字越界时标记 `delegation-shrunk`，未激活的候选被标记 `delegation-candidate-rejected`。其他小组的授权、根策略自己管理的保留名都不受影响。子策略序号按授权独立维护水位，旧序号无法回放；已撤销或缩权的授权只能在新根策略重新给出的范围内签发新子策略。

回答与诊断区分三种状态：

- 已发布且在窗口内：返回地址，出处 `provenance.kind` 为 `root`（根保留名）或 `delegated`，后者附带根序号与摘要、授权序号、小组、小组公钥指纹以及子策略序号与摘要。
- 暂未发布：授权存在但小组没有活动目录，或子策略窗口未开始，返回 NXDOMAIN（`sub-not-yet-valid`、`delegation-unpublished` 的预置候选情形）。
- 已无权发布：授权到期、子目录到期或被撤回而无替代，返回 REFUSED（`grant-expired`、`sub-expired`、`delegation-inactive`）；名字已不在任何授权后缀内时按未发布处理（NXDOMAIN）。

`explain` 的 `publication` 同时给出 `notPublished` 与 `noAuthority`，`selection.grants` 列出覆盖该名的授权、其活动/暂存子序号和是否曾发布过。`audit` 额外校验授权快照与已签名根策略一致、子策略签名与其授权公钥匹配、子水位与指针自洽。


## 切换、查询和退场

- `stage` 校验签名、解析台名、策略范围和序号，然后保存候选。再次上传同一文件可查到原答复。同序号换文件会失败，小于已接收水位的未知序号也会失败。
- `preview --at <UTC毫秒>` 对照当前和候选版本，列出授权后缀及目录变化、候选在该时刻可否生效，以及可能中断的名称和地址。预览不提交状态。
- `activate --serial <候选> --expects <当前或none>` 只在候选有效窗口内生效，要求当前版本仍和操作时的预期一致。值班员可以重试已成功的同一请求。旧版只留历史，无法重新激活。
- `withdraw --serial <当前> --reason <原因>` 撤下当前策略。原因可用 `operator-stop`、`event-ended` 或 `configuration-error`。到期也停止服务，首次观察到到期时会持久登记。新查询无法用旧版本回退。已发出的 DNS 缓存应由客户端按 TTL 失效，撤回无法远程删除客户端持有的回答。
- `status` 给出当前和候选的摘要和状态，`revision --serial <序号>` 给出历史版本及其活动。 `explain --profile <分区> --name <名称>` 给本地运维解释该查询的授权后缀和记录窗口，`changes --after <事件号> --limit <数量>` 按事件顺序翻页。
- `counters --from <UTC毫秒> --through <UTC毫秒>` 查询最近 72 小时内按分钟、策略代、分区、传输和解析决定聚合的计数。可选 `--profile`。统计不含查询名称与客户端地址，按批提交。宕机可能丢失尚未提交的计数。 `audit` 校验持久策略签名及其生命周期记录，出现不一致时返回非零退出。
- 业务判断依赖解析台的可信本机时间。运行期间或相对上一次持久策略变化发现时间回拨时，会返回服务不可用。没有观察到的回拨无法从离线数据库独立推定。

DNS 查询使用 IN 类，支持 A 地址记录。授权范围内不存在当前记录时返回 NXDOMAIN。记录存在而类型不适用时返回空成功。越界或分区未启用时返回 REFUSED。没有有效策略时返回 SERVFAIL。UDP 使用 512 字节预算或合法 EDNS 预算，最大 1232 字节，超出时保留完整问题并设置截断位，客户端可通过 TCP 取得完整地址集。`query` 默认自动重试，也可用 `--transport` 指定传输。
