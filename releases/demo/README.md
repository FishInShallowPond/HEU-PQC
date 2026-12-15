# demo 发布文件

[使用说明](../../projects/demo/README.md) · [文本与图片限制](../../projects/demo/README.md#v40-文本与图片限制) · [更新日志](../../docs/CHANGELOG.md)

当前版本 v4.0 支持 CH9102F 自动匹配 COM、手动选口及 GPIO4 程控复位。本地 Windows 构建输出为 `projects/demo/bin/LC01_DualChip_Demo_v4.0.exe`。

在 `projects/demo` 安装 requirements 和 PyInstaller 后，运行 `scripts/windows/build.cmd` 可重新构建 v4.0。

本地发布包为 `双芯片算法演示_Windows_v4.0.zip`，附 SHA-256 校验文件；Git 仓库不跟踪该压缩包；可从 [GitHub Release](https://github.com/FishInShallowPond/HEU-PQC/releases/tag/demo-v4.0) 下载 Windows 压缩包及 SHA-256 校验文件。测试和真机验证边界见 [v4.0 验证记录](../../projects/demo/docs/verification/verification-v4.0.md)。

历史 EXE、ZIP 及校验文件仍保留在本地，包括 `双芯片算法演示_Windows_v3.3.zip`。
