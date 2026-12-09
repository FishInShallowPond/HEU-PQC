# demo 发布文件

[使用说明](../../projects/demo/README.md) · [更新日志](../../docs/CHANGELOG.md)

当前源码版本 v3.3，新增手动认证解密和独立验证工具。历史 v3.1 EXE 已恢复并保留。源码目录 `projects/demo/bin` 中保留已有 EXE；本目录集中存放本地 v2、v3、v3.1 历史版和 v3.2 ZIP 及已有校验文件。

大型历史 v3 EXE/ZIP 仅保留在本地，不在 GitHub 文件列表中；本页不是这些文件的在线下载链接。可从源码构建 v3.3：在 `projects/demo` 安装 requirements 和 PyInstaller 后运行 `scripts/windows/build.cmd`。打包必须保留 `packaging/pyinstaller/hooks/hook-lc01_demo.application.demo_session.py`。

真实硬件验证状态以项目验证文档为准。

本地新发布包：`双芯片算法演示_Windows_v3.3.zip`，配套 `.sha256`。大型 EXE/ZIP 仍保留在本地，不自动加入 Git 历史。
