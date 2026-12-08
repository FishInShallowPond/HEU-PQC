# demo 工程结构与约定

## 源码职责

```text
src/lc01_demo/
├── cli.py                    # 命令行参数、程序装配、诊断入口
├── __main__.py               # python -m lc01_demo
├── application/              # 业务用例和流程状态机
│   ├── demo_session.py       # 双芯片算法演示
│   └── chat_session.py       # 签名、KEM和聊天会话
├── device/                   # LC01 配置、串口协议和模拟后端
├── crypto/records.py         # HKDF、AEAD、记录与文件分块
├── media/images.py           # 图片校验、缩略图和剪贴板
└── ui/                       # 主窗口、聊天面板、篡改窗口、控件
```

## 命名与放置规则

- Python 包、模块、C 文件和脚本使用有明确职责的英文 `snake_case`；Python 包使用 `lc01_demo` 命名空间，C 公共头文件通过 `lc01/` 引用。
- Markdown 文档使用 `kebab-case`；README、CMakeLists.txt、pyproject.toml 等工具约定名称保留。
- 新源码进入所属模块，项目根目录只放说明、依赖和构建配置；不增加平铺业务文件或兼容导入副本。
- 单元测试位于 `tests/unit`；GUI 测试位于 demo 的 `tests/gui`，会话流程测试位于 demo 的 `tests/integration`，独立进程测试位于 dual 的 `tests/integration`。
- Windows 脚本统一放 `scripts/windows`，以脚本位置解析项目路径，不依赖调用终端目录。
- `bin` 为可运行产物，`build` 为生成文件和测试输出。历史发布包保持原始内容，不作为当前源码布局依据。
- 文档按 `architecture`、`verification`、`plans` 分类；demo 另将产品需求、截图、研究记录及原始日志分入 `product`、`assets/screenshots`、`research`、`archive`。
- 历史日志和发布清单中的文件路径反映当时布局，保留原样；当前路径以本文和 README 为准。

## 本地开发

在项目根目录执行：

```powershell
python -m pip install -e .
python -m lc01_demo
python -m unittest discover -s tests -v
python -m lc01_demo --smoke-test
# Packaging: install optional dependencies first
python -m pip install -e ".[build]"
.\scripts\windows\build.cmd
```

## 本次整理边界

本次调整模块位置、导入命名空间、构建配置、测试发现与文档导航，不改变算法参数、通信报文、密码行为和发布版本。dual 的桌面网络/文件工作线程仍由 Win32 应用模块编排，尚未声称实现可直接编译的 MCU 平台；后续可按现有接口继续拆分运行时。
