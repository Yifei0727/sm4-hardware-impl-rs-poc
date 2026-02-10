# ARM SM4 硬件加速

直接使用 ARM Cryptography Extensions 中的 SM4 硬件指令实现的加密库。

## 特性

- ✅ 直接调用 ARM SM4 硬件指令 (`vsm4e_u32`, `vsm4ekey_u32`)
- ✅ 支持 SM4 ECB 模式加密/解密
- ✅ 运行时 CPU 特性检测
- ✅ 零依赖的硬件加速实现

## 系统要求

- **架构**: ARM64 (aarch64)
- **CPU**: 支持 ARM Cryptography Extensions (SM4)
  - 例如: Cortex-A510, Cortex-A710, Cortex-X2 等
- **编译器**: Rust nightly (需要 unstable features)

## 验证 CPU 支持
