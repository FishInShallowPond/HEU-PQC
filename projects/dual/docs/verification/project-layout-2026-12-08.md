# dual 内部工程整理验证

日期：2026-12-08。程序版本保持不变，本次主要调整文件职责、命名空间与开发入口。

## 本机验证

- `scripts/windows/build.ps1`：重构后构建成功，4/4 CTest 通过。
- 包内 EXE `--self-test` 和 `--gui-smoke`：退出 0。
- 双进程集成测试：正常、signature、finish、confirm、record、ct、mode 共 7/7 通过。
- `scripts/windows/package.ps1 -OutputDirectory build/layout-validation`：源码、嵌套 CMake、脚本、测试及运行文件成功打包；TEMP staging 中自检和 GUI 冒烟均通过。
- 原 `releases/dual/LC01_Secure_Link_Windows_v0.zip` 的 SHA-256 与原校验文件一致。

## 保留和限制

- 历史发布 EXE/ZIP 保持原样，新构建验证产物放在本地 build 目录，没有覆盖历史发布包。
- 当前 Markdown 本地链接检查通过；历史日志和清单中的路径保留发布时含义。
- 验证属于软件、协议替身或软件密码后端验证，不代表真实 LC01 双板、MCU、功耗或 QKD 已验证。
