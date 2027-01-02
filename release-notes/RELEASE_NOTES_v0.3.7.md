# Weir v0.3.7 Release Notes / 发布说明

## Subscription Auth & Adapter Coexistence / 订阅认证与虚拟网卡并存

**English**

- **Basic Auth subscription URLs:** subscription downloads now accept URLs with embedded Basic Auth credentials, percent-decode the user and password components, send a standard `Authorization: Basic` header only to the original origin, strip it on cross-origin redirects, and reject redirects that carry embedded credentials.
- **External virtual adapter coexistence:** dismissing the external virtual adapter conflict notice now keeps it dismissed while the same adapter conflict persists and shows it again only after the conflict clears or changes; Settings adds an off-by-default "Allow coexisting with other virtual adapters" option that suppresses the notice and skips the external TUN conflict guard when route tables are managed manually.

**简体中文**

- **Basic Auth 订阅链接：** 订阅下载现支持包含 Basic Auth 凭据的 URL，按百分号解码用户名与密码，仅向原始源发送标准 `Authorization: Basic` 请求头，跨源重定向时自动剥离，并拒绝携带嵌入凭据的重定向。
- **外部虚拟网卡并存：** 关闭外部虚拟网卡冲突提示后，在同类冲突持续期间不再反复弹出，仅在冲突消失或适配器变化后重新提示一次；设置中新增默认关闭的“允许与其他虚拟网卡并存”选项，开启后将抑制该提示并在自行管理路由表时跳过外部 TUN 冲突拦截。
