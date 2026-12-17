#include "secret_store.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dpapi.h>

#pragma comment(lib, "crypt32.lib")

namespace secret_store {

    bool Protect(const totp::Secret& secret, std::vector<uint8_t>& blob) {
        DATA_BLOB in{};
        in.pbData = const_cast<BYTE*>(secret.data());
        in.cbData = static_cast<DWORD>(secret.size());
            DATA_BLOB out{};
        // CRYPTPROTECT_LOCAL_MACHINE 表示所有用户可解密，慎用！
        // 不加该标志则仅当前登录用户可解密
        if (!CryptProtectData(&in, L"TOTP Secret", nullptr, nullptr, nullptr, 0, &out)) {
            return false;
        }
        blob.assign(out.pbData, out.pbData + out.cbData);
        LocalFree(out.pbData);
        return true;
    }

    bool Unprotect(const std::vector<uint8_t>& blob, totp::Secret& secret) {
        DATA_BLOB in{};
        in.pbData = const_cast<BYTE*>(blob.data());
        in.cbData = static_cast<DWORD>(blob.size());

        DATA_BLOB out{};
        if (!CryptUnprotectData(&out, nullptr, nullptr, nullptr, nullptr, 0, &in)) {
            return false;
        }

        bool ok = (out.cbData == totp::kSecretBytes);
        if (ok) {
            memcpy(secret.data(), out.pbData, totp::kSecretBytes);
        }
        SecureZeroMemory(out.pbData, out.cbData);
        LocalFree(out.pbData);
        return ok;
    }

} // namespace secret_store