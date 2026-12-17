#include "totp.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>

#include <cstdio>
#include <ctime>

#pragma comment(lib, "bcrypt.lib")

namespace totp {

void SecureZero(void* p, size_t n) {
    SecureZeroMemory(p, n);
}

bool GenerateSecret(Secret& out) {
    NTSTATUS st = BCryptGenRandom(
        nullptr,
        out.data(),
        static_cast<ULONG>(out.size()),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return BCRYPT_SUCCESS(st);
}

bool HmacSha256(const uint8_t* key, size_t keyLen,
                const uint8_t* msg, size_t msgLen,
                uint8_t out[32]) {
    BCRYPT_ALG_HANDLE  hAlg  = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::vector<uint8_t> hashObj;
    bool ok = false;

    do {
        if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(
                &hAlg, BCRYPT_SHA256_ALGORITHM, nullptr,
                BCRYPT_ALG_HANDLE_HMAC_FLAG))) {
            break;
        }

        DWORD objLen = 0, cb = 0;
        if (!BCRYPT_SUCCESS(BCryptGetProperty(
                hAlg, BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&objLen),
                sizeof(objLen), &cb, 0))) {
            break;
        }
        hashObj.resize(objLen);

        if (!BCRYPT_SUCCESS(BCryptCreateHash(
                hAlg, &hHash, hashObj.data(), objLen,
                const_cast<PUCHAR>(key), static_cast<ULONG>(keyLen), 0))) {
            break;
        }

        if (!BCRYPT_SUCCESS(BCryptHashData(
                hHash, const_cast<PUCHAR>(msg),
                static_cast<ULONG>(msgLen), 0))) {
            break;
        }

        if (!BCRYPT_SUCCESS(BCryptFinishHash(hHash, out, 32, 0))) {
            break;
        }

        ok = true;
    } while (false);

    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg)  BCryptCloseAlgorithmProvider(hAlg, 0);
    if (!hashObj.empty()) SecureZero(hashObj.data(), hashObj.size());
    return ok;
}

uint32_t Hotp(const Secret& secret, uint64_t counter) {
    // 1) 计数器编码为 8 字节大端
    uint8_t msg[8];
    for (int i = 7; i >= 0; --i) {
        msg[i] = static_cast<uint8_t>(counter & 0xFF);
        counter >>= 8;
    }

    // 2) HMAC-SHA256
    uint8_t mac[32];
    if (!HmacSha256(secret.data(), secret.size(), msg, sizeof(msg), mac)) {
        return 0;
    }

    // 3) 动态截断（RFC 4226 §5.3）
    const uint8_t offset = mac[31] & 0x0F;   // 低 4 位，范围 0..15
    const uint32_t bin =
        (static_cast<uint32_t>(mac[offset])     << 24) |
        (static_cast<uint32_t>(mac[offset + 1]) << 16) |
        (static_cast<uint32_t>(mac[offset + 2]) <<  8) |
        (static_cast<uint32_t>(mac[offset + 3]));

    // 4) 取 31 位并模 10^6
    SecureZero(mac, sizeof(mac));
    return (bin & 0x7FFFFFFFu) % 1000000u;
}

std::string TotpAt(const Secret& secret, uint64_t unixSeconds) {
    const uint64_t step = unixSeconds / kPeriod;
    const uint32_t code = Hotp(secret, step);

    char buf[8];
    std::snprintf(buf, sizeof(buf), "%06u", static_cast<unsigned>(code));
    return std::string(buf);
}

std::string TotpNow(const Secret& secret) {
    return TotpAt(secret, static_cast<uint64_t>(std::time(nullptr)));
}

bool ConstantTimeEquals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

uint64_t MatchStep(const Secret& secret, const std::string& code,
                   uint64_t nowUnix, int window) {
    if (code.size() != kDigits) return UINT64_MAX;
    for (char c : code) {
        if (c < '0' || c > '9') return UINT64_MAX;
    }

    const uint64_t current = nowUnix / kPeriod;

    for (int d = -window; d <= window; ++d) {
        if (d < 0 && current < static_cast<uint64_t>(-d)) continue;

        const uint64_t s = current + static_cast<int64_t>(d);
        char buf[8];
        std::snprintf(buf, sizeof(buf), "%06u",
                      static_cast<unsigned>(Hotp(secret, s)));

        if (ConstantTimeEquals(std::string(buf), code)) {
            return s;   // 命中，交由上层做防重放判定
        }
    }
    return UINT64_MAX;
}

// ---------- Base32 ----------

std::string Base32Encode(const uint8_t* data, size_t len) {
    static const char* kAlpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string out;
    out.reserve((len * 8 + 4) / 5);

    uint32_t buffer = 0;
    int bits = 0;
    for (size_t i = 0; i < len; ++i) {
        buffer = (buffer << 8) | data[i];
        bits += 8;
        while (bits >= 5) {
            out.push_back(kAlpha[(buffer >> (bits - 5)) & 0x1F]);
            bits -= 5;
        }
    }
    if (bits > 0) {
        out.push_back(kAlpha[(buffer << (5 - bits)) & 0x1F]);
    }
    return out;
}

bool Base32Decode(const std::string& in, std::vector<uint8_t>& out) {
    auto value = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a';
        if (c >= '2' && c <= '7') return c - '2' + 26;
        return -1;
    };

    out.clear();
    uint32_t buffer = 0;
    int bits = 0;

    for (char c : in) {
        if (c == '=' || c == ' ' || c == '-') continue;
        const int v = value(c);
        if (v < 0) return false;

        buffer = (buffer << 5) | static_cast<uint32_t>(v);
        bits += 5;
        if (bits >= 8) {
            out.push_back(static_cast<uint8_t>((buffer >> (bits - 8)) & 0xFF));
            bits -= 8;
        }
    }
    return true;
}

std::string BuildOtpAuthUri(const std::string& issuer,
                            const std::string& account,
                            const Secret& secret) {
    // 注：生产环境应对 issuer/account 做 URL 编码
    std::string uri = "otpauth://totp/";
    uri += issuer + ":" + account;
    uri += "?secret=" + Base32Encode(secret.data(), secret.size());
    uri += "&issuer=" + issuer;
    uri += "&algorithm=SHA256&digits=6&period=30";
    return uri;
}

} // namespace totp