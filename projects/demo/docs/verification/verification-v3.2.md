# v3.2 聊天式文本与图片通信验证 — 2026-11-03

同一主窗口保留算法演示，并将通信模式重构为单一聊天时间线。支持A/B双向文本与PNG/JPEG/WebP图片、Ctrl+V粘贴、缩略图、查看、另存和完整文件下载。通信页不提供故障或重放按钮，界面不显示版本号。

## 自动测试

- `python -m unittest discover -s tests -v`：**93/93通过**，退出码0。完整输出见[test-results-v3.2.txt](../archive/logs/test-results-v3.2.txt)。
- 原有13种算法双芯片流程与篡改回归继续通过。
- 7种签名配置、6种KEM配置均完成一键签名验签、KEM、KEM结果签名绑定和文本/文件通道建立。
- 文本与图片共享同一方向序号；图片按文件开始、60KiB数据块、文件结束记录传输，Nonce继续由方向前缀+全局序号构成。
- 图片发送/接收、双向图片、PNG/JPEG/WebP格式识别、原始字节保留、SHA-256一致、16MiB文件限制、32兆像素限制、损坏图片、MIME/扩展名不符和文件名路径穿越均有测试。
- Ctrl+V剪贴板图片、附件预览、聊天时间线、缩略图消息、图片另存、重键后聊天和图片历史保留均通过真实Tk测试。
- 文件块tag/密文篡改、缺块、乱序、缺少结束、结束tag篡改、整文件SHA-256错误均在完整交付前拒绝，不产生可查看文件。
- 密钥检查器默认显示掩码/指纹，勾选后可显示并复制K(A端)、K(B端)、A→B和B→A AES密钥；快照及导出不包含原始密钥，关闭后清除本地显示。
- 模式按钮固定尺寸，切换仅改变颜色，1320×900和最小1120×780下窗口尺寸不变；聊天输入框位于消息区下方。通信页拥有独立算法、端口、波特率、超时和刷新控件，不修改算法演示页端口。
- 右侧栏可拖动调宽和隐藏/恢复；连接区按钮在窄侧栏中保留完整文字；“会话密钥”和“密文/报文”页签可切换。
- 文本完整报文与图片逐块Nonce、报文头、密文、标签、原始/实际交付HEX可在侧栏查看和复制；图片逐块HEX不写入导出文件，导出保留元数据、哈希和摘要。
- “清空聊天”只移除页面消息和临时附件，底层`exchange.history`保持不变并可继续导出。
- 算法演示和通信模式的复选框使用明确 `✓` 标记，未选中为空白。
- `ruff check --select F,E9`与Python编译检查通过。

## Tk与打包验证

- `python main.py --smoke-test --screenshot docs/preview.png`：退出码0、stderr为空；包含v2正常/篡改流程，以及聊天文本、图片、文件哈希、密钥检查和重新建钥。见[gui-smoke-v3.2.log](../archive/logs/gui-smoke-v3.2.log)。
- 截图：算法演示[preview_demo.png](../assets/screenshots/preview-demo.png)；聊天与图片[preview_v3.2.png](../assets/screenshots/preview-v3.2.png)；图片逐块报文[preview_v3.2_packet.png](../assets/screenshots/preview-v3.2-packet.png)。截图为当前窗口内容1336×939像素；截图入口直接从Tk窗口DC读取，避免高DPI或窗口超出屏幕时误抓桌面背景。
- Windows x64单文件：`bin/LC01_DualChip_Demo_v3.2.exe`，大小**18,860,308B**，SHA256 **`0F28D3AD26782F433011601F8D05805EB1D9316307EE77AFA748398803C30542`**。
- EXE从独立TEMP工作目录运行`--smoke-test`，退出码0、stderr为空，见[packaged-smoke-v3.2.txt](../archive/logs/packaged-smoke-v3.2.txt)。构建日志见[build-v3.2.log](../archive/logs/build-v3.2.log)。
- 完整包`../双芯片算法演示_Windows_v3.2.zip`包含源码、v3.2 EXE和已验证的v3.1历史EXE，不含签名密钥、身份资料或构建缓存；SHA256记录在同级`.sha256`文件。
- v3.1历史EXE已按历史发布SHA-256精确恢复为`5C6D3ACC85A1E6E33791E4A982F18A072B4CB656A1A195B71ACC3B0A617BCA05`，并从独立TEMP目录验证，见[v3.1-restoration.md](v3.1-restoration.md)。另有独立`../双芯片算法演示_Windows_v3.1_历史版.zip`归档。

## 边界

- 本轮没有打开真实COM端口。PQC签名和KEM响应来自明确标识的哈希协议替身；真实双板签名、验签、算法切换、KEM和重新建钥仍需现场验证。
- 芯片1本次签名公钥在同一握手内交给芯片2，因此不宣称跨会话长期身份认证或防复制硬件身份。
- 图片业务数据未经过芯片UART；当前仍由同一Windows进程的内存记录层交付。双电脑TCP仍未实现。
- 通信记录的图片载荷只在内存中重组，验证后保存到应用临时附件目录供聊天显示；导出JSON保存元数据和哈希，不嵌入原始图片或密钥。
- 图片逐块完整密文HEX仅保留在当前进程内存，不写入导出JSON；导出仍保留逐块序号、报文头、密文长度和故障标记。
- 这是演示协议，不是TLS，也没有经过独立密码协议安全证明。
