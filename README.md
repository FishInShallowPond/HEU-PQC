# HEU-PQC / LC01 PQC

LC01 PQC 芯片演示与双设备安全通信工程。仓库包含三个程序：**demo** 是单机双板演示，**lan** 是 Python 局域网双端演示，**dual** 是原生 Secure Link v0。

## 选择程序

| 项目 | demo：双芯片演示 | lan：Python 局域网演示 | dual：Secure Link |
| --- | --- | --- | --- |
| 当前版本 | v4.0，保留历史 EXE | v0.1.0 | v0 |
| 部署 | 一台 Windows + 两块 LC01 | 两台 Windows + 每台一块 LC01 + 局域网 | 两台 Windows + 每台一块 LC01 + 局域网 |
| 功能 | 13 种算法配置、分步/一键、篡改与 HEX 对比、文本和图片聊天 | 附近设备、多会话、未读红点、加密文本和图片；每会话选择模式与算法 | 双向签名、KEM、指纹确认、双向文本与文件、ACK、重新建钥 |
| 业务传输 | 同一电脑内存转交 | TCP / TLS 1.3 | TCP 网络 |
| 技术 | Python / Tkinter | Python / Tkinter / mDNS | C99 / Win32 / WinSock / OpenSSL |
| 说明 | [demo 使用与配置](projects/demo/README.md) | [lan 使用与配置](projects/lan/README.md) | [dual 使用与配置](projects/dual/README.md) |
| 发布 | [demo 发布索引](releases/demo/README.md) | [LAN Windows 下载](https://github.com/FishInShallowPond/HEU-PQC/releases/tag/lan-v0.1.0) | [dual v0 下载](releases/dual/LC01_Secure_Link_Windows_v0.zip) |

## 分层目录

```text
HEU-PQC/
├── projects/
│   ├── demo/
│   │   ├── src/lc01_demo/    # application, device, crypto, media, ui
│   │   ├── tests/           # unit, integration, gui
│   │   ├── scripts/windows/ # run, build
│   │   ├── packaging/       # PyInstaller hooks
│   │   ├── docs/            # architecture, product, verification, assets, archive
│   │   └── pyproject.toml   # Python 包、依赖及启动入口
│   ├── lan/
│   │   ├── src/lc01_lan/    # application, device, protocol, transport, ui
│   │   ├── tests/           # unit, integration
│   │   ├── scripts/windows/ # build
│   │   ├── docs/            # architecture, plans
│   │   └── pyproject.toml   # Python 包、依赖及启动入口
│   └── dual/
│       ├── src/             # app, core, crypto, device, platform/windows, ui/windows
│       ├── include/lc01/    # 命名空间公共 C 头文件
│       ├── tests/           # unit, integration
│       ├── scripts/windows/ # build, package, test_integration
│       ├── docs/            # architecture, verification, plans
│       └── CMakeLists.txt   # 子目录构建入口
├── releases/                # demo/dual 发布归档；LAN Windows 包见 GitHub Releases
└── docs/                    # 总更新日志和需求笔记
```

项目内部保留各自运行、构建、测试入口，构建产物和缓存不提交。历史归档内容保持发布时布局，解压包里的目录名可能与当前源码目录不同。

Demo v4.0 新增 CH9102F 自动选口和 GPIO4 程控复位，支持三种认证加密算法，并将握手保护与业务加密分开。Windows EXE 和 ZIP 保留在本地。详见[更新日志](docs/CHANGELOG.md)和 [v4.0 验证记录](projects/demo/docs/verification/verification-v4.0.md)。

## demo 快速使用

在 `projects/demo` 中运行 `bin/LC01_DualChip_Demo_v4.0.exe`，或从源码启动：

```powershell
cd projects/demo
python -m pip install -r requirements.txt
python -m lc01_demo
```

连接两路本机串口，默认波特率 38580；选择“算法演示”或“文本加密通信”。无板可选流程模拟。通信页支持独立串口刷新、文本、图片及 Ctrl+V 粘贴图片。详细步骤见 [demo README](projects/demo/README.md)。

## dual 快速使用

下载 [Windows v0 ZIP](releases/dual/LC01_Secure_Link_Windows_v0.zip)，解压后将整套运行文件复制到两台电脑，保留 EXE 旁的 `libcrypto-3-x64.dll`。

1. A 选监听，B 选连接；B 填 A 的局域网 IPv4，两端 TCP 端口均为 `44700`。
2. 两端选择相同模式。硬件模式各选本机 LC01 的 COM 口，波特率默认 `38580`；无板时两端均选“软件验证”。
3. A 先监听，B 再连接；防火墙按实际网络环境允许局域网访问。
4. 自动签名和建钥后，通过可信独立渠道核对完整 64 HEX 会话指纹，两端分别“确认一致”后收发文本/文件。
5. 单文件最大 16 MiB。默认接收目录 `%LOCALAPPDATA%\LC01_Secure_Link\Received`；重新建钥后需再次核对指纹。

[dual 完整说明](projects/dual/README.md) · [协议](projects/dual/docs/architecture/protocol-v0.md) · [验证记录](projects/dual/docs/verification/verification-v0.md)

## lan 快速使用

从仓库根目录安装并启动：

```powershell
python -m pip install -e projects/demo -e projects/lan
python -m lc01_lan
```

两端都需使用新版，并在发送前核对完整会话指纹。Windows 本地构建产物位于 `projects/lan/bin/LC01_LAN_Demo.exe`。界面操作与打包命令见 [lan README](projects/lan/README.md)。

## 开发与验证

```powershell
# demo：在项目目录执行
cd projects/demo
python -m unittest discover -s tests -v
python -m lc01_demo --smoke-test

# dual：从仓库根目录执行，工具链路径按本机配置
.\projects\dual\scripts\windows\build.ps1 -ToolchainRoot 'D:\Config Files\MSYS2\ucrt64'
.\projects\dual\scripts\windows\package.ps1
```

dual 打包默认输出到 `releases/dual`。各项目的源码和自动测试在各自目录中维护。大型历史 demo EXE/ZIP 保留在本地，不重复加入 Git 历史，后续可通过 GitHub Releases 分发。

## 验证与安全边界

- demo 流程模拟使用协议替身，不验证真实 PQC；dual 软件验证使用 OpenSSL ML-DSA-44/ML-KEM-512，不能作为 LC01 硬件验证证据。
- 真实双板互通、签名/KEM 连续切换及重新建钥仍需现场验证。
- dual 使用自定义研究演示协议；临时签名公钥不等于长期可信身份，本次信任需要经独立渠道核对会话指纹。网络不发送 SK、原始 K 或业务密钥。
- MCU 移植、吞吐、功耗、真实 QKD 与混合供钥尚未实现或验证；未声称指标优于商用安全通信产品。

内部目录职责及命名规则见 [demo 工程结构](projects/demo/docs/architecture/project-layout.md)、[lan 工程结构](projects/lan/docs/architecture/project-layout.md)和 [dual 工程结构](projects/dual/docs/architecture/project-layout.md)。

完整版本记录见 [更新日志](docs/CHANGELOG.md)。
