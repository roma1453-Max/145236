#pragma once
#include "totp.h"
#include <vector>

namespace secret_store {

    // 用当前用户凭据加密（绑定登录用户，跨机器不可解密）
    bool Protect(const totp::Secret& secret, std::vector<uint8_t>& blob);

    // 解密，校验长度必须为 32 字节
    bool Unprotect(const std::vector<uint8_t>& blob, totp::Secret& secret);

} // namespace secret_store