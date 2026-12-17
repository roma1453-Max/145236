#pragma once
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace totp {

    constexpr size_t   kSecretBytes = 32;   // 256 bit
    constexpr uint32_t kPeriod      = 30;   // 30 秒
    constexpr uint32_t kDigits      = 6;    // 6 位
    constexpr int      kWindow      = 1;    // ±1 时间窗口

    using Secret = std::array<uint8_t, kSecretBytes>;

    // 使用系统 CSPRNG 生成 256-bit 密钥
    bool GenerateSecret(Secret& out);

    // 内存安全擦除
    void SecureZero(void* p, size_t n);

    // Base32（RFC 4648，无填充也可解）
    std::string Base32Encode(const uint8_t* data, size_t len);
    bool        Base32Decode(const std::string& in, std::vector<uint8_t>& out);

    // HMAC-SHA256
    bool HmacSha256(const uint8_t* key, size_t keyLen,
                    const uint8_t* msg, size_t msgLen,
                    uint8_t out[32]);

    // HOTP：RFC 4226 动态截断
    uint32_t Hotp(const Secret& secret, uint64_t counter);

    // TOTP
    std::string TotpAt(const Secret& secret, uint64_t unixSeconds);
    std::string TotpNow(const Secret& secret);

    // 校验：返回命中的时间步 step；失败返回 UINT64_MAX
    uint64_t MatchStep(const Secret& secret, const std::string& code,
                       uint64_t nowUnix, int window = kWindow);

    // 常量时间比较，防时序侧信道
    bool ConstantTimeEquals(const std::string& a, const std::string& b);

    // 生成 otpauth:// URI（供二维码扫描）
    std::string BuildOtpAuthUri(const std::string& issuer,
                                const std::string& account,
                                const Secret& secret);

} // namespace totp