# Demo v4.0 验证记录

日期：2026-12-15。对象：一台 Windows 电脑连接两块 LC01 的 Demo；双设备 Secure Link 不在本次发布范围内。

| 检查项 | 结果 |
| --- | --- |
| `python -m unittest discover -s tests -q`（源码） | 118 项通过 |
| `LC01_DualChip_Demo_v4.0.exe --simulate --smoke-test` | 退出码 0 |
| `LC01_DualChip_Demo_v4.0.exe --verify --smoke-test` | 退出码 0 |

回归覆盖 CH9102F 串口与 GPIO 调用的测试替身、握手阶段与 Finished 校验、三种认证加密算法、报文处理和界面。流程模拟使用协议替身，不能证明板卡算法通过。待真机验收：GPIO4 实际复位波形及复位后初始化、两板连续切换 KEM 和签名配置、业务收发及重新建钥。

Windows EXE SHA-256：`E43E5E5C887B146BBC2ABC2104C2A19BE29A596EAC739A9D68543EC9EC4B77F6`。
