# Demo v4.0 验证记录

验证对象为一台 Windows 电脑连接两块 LC01 的 Demo。

## 2026-12-16 双板实测

**结论：Demo v4.0 双板实测通过。** 测试使用两块各带 CH9102F 的 LC01 板，运行 Demo 的真实硬件模式。

| 检查项 | 现场结果 |
| --- | --- |
| 双板连接与初始化 | 两路串口在 USB 连接恢复后正常工作。Demo 完成 GPIO4 程控复位及 LC01 初始化。 |
| 算法演示 | Kyber512 演示流程通过。 |
| 文本加密通信 | 双板握手与加密通信通过。握手依次完成 KEM、会话签名验签、双向 Finished 校验和流量密钥派生。 |

测试中原 COM8 一度在 UART 写入时中断，随后 Windows 在同一 USB 端口报告设备描述符请求失败。现场确认 USB 连接松动。重新插牢后，双板测试通过。

本节记录现场功能结果。GPIO4 的脉宽和波形、各算法组合覆盖率及连续换钥次数属于单独的量化检查项。

## 2026-12-15 软件验证

| 检查项 | 结果 |
| --- | --- |
| `python -m unittest discover -s tests -q`（源码） | 118 项通过 |
| `LC01_DualChip_Demo_v4.0.exe --simulate --smoke-test` | 退出码 0 |
| `LC01_DualChip_Demo_v4.0.exe --verify --smoke-test` | 退出码 0 |

回归覆盖 CH9102F 串口与 GPIO 调用的测试替身、握手阶段与 Finished 校验、三种认证加密算法、报文处理和界面。流程模拟的 KEM 和签名响应来自协议替身。

Windows EXE SHA-256：`E43E5E5C887B146BBC2ABC2104C2A19BE29A596EAC739A9D68543EC9EC4B77F6`。
