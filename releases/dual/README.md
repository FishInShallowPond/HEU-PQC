# dual / LC01 Secure Link v0

[下载 Windows v0 ZIP](LC01_Secure_Link_Windows_v0.zip) · [SHA-256](LC01_Secure_Link_Windows_v0.zip.sha256) · [使用说明](../../projects/dual/README.md)

解压后运行包内 `bin/LC01_Secure_Link_v0.exe`，保留旁边的 DLL 和许可证，无需 Python。历史归档保持原样，包内顶层目录仍叫 `lc01_secure_link`。

两台 Windows 在同一局域网，A 监听、B 连接，默认 TCP 44700；硬件模式各连接本机 LC01（38580 波特），无板可两端均用软件验证模式。完整会话指纹核对并双方确认后才能通信。

ZIP SHA-256：`7887D091A492C1DACDC75B469A2A767D66411211FECA0177843FE02CA0902004`。

真实双板互通、MCU 和能耗仍待验证。源码打包脚本默认输出本目录；重新打包会生成新归档及对应校验文件。
