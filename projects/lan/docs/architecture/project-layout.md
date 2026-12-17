# LC01 LAN Demo 工程结构

本项目目录为 `projects/lan/`，面向两台电脑通过局域网进行双端演示。仓库中的 [Demo 4.0](../../../demo/README.md) 提供 LC01 驱动和握手密码组件。

## 文件与目录命名

| 用途 | 名称或约定 |
| --- | --- |
| 应用名称 | LC01 LAN Demo · LC01 局域网双端演示 |
| Python 分发名和桌面命令 | `lc01-lan-demo` |
| Python 导入名和模块启动入口 | `lc01_lan` · `python -m lc01_lan` |
| Windows 本地可运行产物 | `bin/LC01_LAN_Demo.exe` |
| Python 源码、测试和脚本 | 职责明确的英文 `snake_case`，测试文件以 `test_` 开头 |
| Markdown 文档 | 英文 `kebab-case`，`README.md` 等工具约定名称保留 |
| 正式 Windows 压缩包 | `LC01_LAN_Demo_Windows_x64_v<版本>.zip`，版本以 `pyproject.toml` 为准 |

## 目录与职责

```text
projects/lan/
├── README.md
├── pyproject.toml
├── src/lc01_lan/
│   ├── __main__.py
│   ├── cli.py                     # 参数、桌面启动和冒烟
│   ├── config.py                  # 本机设置、会话算法与提供方
│   ├── application/
│   │   ├── chat_session.py        # 会话编排、确认和消息事件
│   │   └── media.py               # 图片边界、校验与分块
│   ├── device/
│   │   ├── crypto_backend.py      # LC01 与软件后端选择
│   │   └── software_provider.py   # PQMagic 调用与绑定
│   ├── protocol/
│   │   └── handshake.py           # Hello、签名、Finished 和 PSK 派生
│   ├── transport/
│   │   ├── lan_service.py         # mDNS 发现与 TCP 接听
│   │   ├── framing.py             # 有界读取基础与长度字段
│   │   └── tls_channel.py         # TLS 通道与实际密文记录
│   └── ui/
│       ├── main_window.py         # 设备列表、聊天区、配置和确认
│       ├── packet_viewer.py       # 报文查看与复制
│       ├── theme.py               # 通用颜色与字体
│       └── widgets.py             # 气泡与共享控件行为
├── tests/
│   ├── unit/test_crypto_backend.py
│   └── integration/test_lan_integration.py
├── scripts/windows/build.ps1
├── docs/
│   ├── architecture/project-layout.md
│   └── plans/lan-migration.md
├── bin/                           # 本地可运行产物
└── build/                         # PyInstaller 及本地检查产物
```

界面发出操作并消费会话事件，会话层协调设备、握手和传输。LC01 与 CH9102F 命令由设备层调用，TLS 和 mDNS 放在传输层。配置定义由源码复用，自动化脚本和校验入口保留；v0.1.0 发布仅做了静态校验，未运行测试或双机实物联调。打包与运行命令见[使用说明](../../README.md)。
