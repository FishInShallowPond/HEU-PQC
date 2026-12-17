# LAN 软件密码提供程序

本目录的 libpqmagic_std.dll 供 Windows x64 LAN 演示使用。它不是 LC01 固件，不属于 Python 自带模块，也不等同于 Demo 的流程模拟器。

## 来源和构建

- 上游：[pqcrypto-cn/PQMagic，提交 05c03afbd226521d9e459e3c43689d4675c056a0](https://github.com/pqcrypto-cn/PQMagic/tree/05c03afbd226521d9e459e3c43689d4675c056a0)。上游根目录 LICENSE、NOTICE 原样随附；项目代码 Apache-2.0，其他来源的声明见 NOTICE。Kyber、Dilithium 源自 pq-crystals（CC0 或 Apache-2.0），Keccak / FIPS202 归属见 NOTICE。
- 源码 ZIP 的 SHA-256：6C8947EB3776EE4A92EF922456F4E73A231963E707C2899DB6AD538537FDC8BF。DLL 的编译产物哈希见 SHA256SUMS。运行时从固定文件位置加载并校验，哈希用于发现文件缺失或变更，不代表发行者数字签名。
- 本机构建：MinGW-w64 UCRT64 GCC 15.2.0、CMake、Ninja，PQMagic 标准实现，USE_SHAKE=ON、USE_SM3=OFF。只修改上游临时 CMakeLists.txt 中的 -march=native/-mtune=native，改用 x86-64/generic。无算法源码修改。DLL 只导入 Windows 系统的 ADVAPI32、KERNEL32 和通用 C 运行库；随机源为上游 utils/randombytes.c 的 Windows CryptoAPI。无额外密码库 DLL 依赖。
- 在 LAN 项目根目录执行脚本 scripts/windows/build-pqmagic.ps1 可从固定源码重建；也可用 -Archive 提供 SHA-256 一致的本地 ZIP。仅生成动态库，不安装到系统。未启用上游测试、KAT 或基准目标。新编译的 DLL 可能有不同时间戳，按脚本同步生成 SHA256SUMS 后重新打包。
- [上游 API 定义](https://github.com/pqcrypto-cn/PQMagic/blob/05c03afbd226521d9e459e3c43689d4675c056a0/include/pqmagic_api.h)给出参数宽度和原型。软件使用原 Kyber / Dilithium 接口而非 ML-KEM / ML-DSA；Aigis-SIG 使用空签名上下文。未将裸密钥或共享秘密写盘。

## 模式和互通边界

两种模式都可选 Kyber512、768、1024 或 Aigis-ENC 1、2、3，以及 Dilithium 2、3、5 或 Aigis-SIG 1、2、3。软件库没有对应 Aigis-SIG II-B 的原生实现，未冒用 II 代替。三种对称算法由主机上的 cryptography 提供：AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305。

- 软件模式：PQMagic 完成封装、解封装、签名、验签。
- 软硬件协同：签名和验签始终使用 LC01 的对应配置；Kyber512 也在芯片执行。其余五种封装算法在主机使用 PQMagic 的真实参数宽度执行，因为当前 LC01 演示串口驱动为所有 KEM 配置定义相同的 800 B 公钥和 768 B 密文。此处为明确的任务划分，串口故障不会回退到软件。
- LC01 签名数据宽度来自 lc01_demo.device.profiles.PROFILES。例如 Aigis-SIG I 在芯片接口中公钥/签名为 1312/2420 B，而 PQMagic 为 1056/1852 B。选择项名称一致不等于算法版本、编码或硬件性能已互相验证，其他配置也不根据长度相等推定互通。
- LC01-LAN/2 把提供程序、算法及 AEAD 都写入套件标识。接听方确认来电方案后，两端按同一套件工作；不混用两种模式，不兼容上版 LAN/1。每次均需双方核对指纹。握手与应用层采用所选 AEAD 和分离密钥；TLS 1.3 的外层密码套件独立协商。
- 本次只完成源码、编译和静态核对；不代表已做互通测试、真板验证或安全审计。
