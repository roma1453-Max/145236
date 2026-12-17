#include "totp.h"
#include "secret_store.h"
#include "replay_guard.h"
#include <iostream>
#include <ctime>

int main() {
    // ==================== 1. 生成密钥 ====================
    totp::Secret secret;
    if (!totp::GenerateSecret(secret)) {
        std::cerr << "Failed to generate secret!" << std::endl;
        return 1;
    }

    // ==================== 2. 显示密钥和动态码 ====================
    std::cout << "=== TOTP on Windows ===" << std::endl;
    std::cout << "Generated Secret (Base32): "
              << totp::Base32Encode(secret.data(), secret.size())
              << std::endl;

    std::string currentCode = totp::TotpNow(secret);
    std::cout << "Current 6-digit TOTP Code: " << currentCode << std::endl;

    // 安全擦除内存中的密钥
    totp::SecureZero(secret.data(), secret.size());

    return 0;
}