# demo 内部工程整理验证

日期：2026-12-08。程序版本保持不变，本次主要调整文件职责、命名空间与开发入口。

## 本机验证

- `python -m pip install --no-deps --no-build-isolation -e projects/demo`：成功，安装为 `lc01_demo` 包。
- `python -m unittest discover -s tests -q`：重新归类后 93/93 通过，包含 unit、integration、gui。
- `python -m lc01_demo --smoke-test`：退出 0。
- `scripts/windows/build.ps1 -OutputDirectory build/layout-validation/bin`：打包成功。
- 新 EXE 复制到独立 TEMP 目录执行 `--smoke-test`：退出 0，stderr 为空。
- 打包器此前误收集其他应用的同名 OpenSSL DLL；构建脚本已显式选择当前 Conda Python 环境的配套 DLL，修复后重新打包验证通过。普通 Python wheel 保留其默认依赖收集方式。

## 保留和限制

- 历史发布 EXE/ZIP 保持原样，新构建验证产物放在本地 build 目录，没有覆盖历史发布包。
- 当前 Markdown 本地链接检查通过；历史日志和清单中的路径保留发布时含义。
- 验证属于软件、协议替身或软件密码后端验证，不代表真实 LC01 双板、MCU、功耗或 QKD 已验证。
