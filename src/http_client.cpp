#include "http_client.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#include <sstream>
#include <thread>

#pragma comment(lib, "winhttp.lib")

namespace http_client {

static bool ParseUrl(const std::string& url, std::string& host,
                     std::string& path, INTERNET_PORT& port, bool& isHttps) {
    // 简单解析，生产环境应使用更健壮的 URL 解析库
    isHttps = (url.find("https://") == 0);
    size_t start = isHttps ? 8 : 7; // https:// or http://

    size_t slashPos = url.find('/', start);
    if (slashPos == std::string::npos) {
        host = url.substr(start);
        path = "/";
    } else {
        host = url.substr(start, slashPos - start);
        path = url.substr(slashPos);
    }

    // 处理端口
    size_t colonPos = host.find(':');
    if (colonPos != std::string::npos) {
        port = static_cast<INTERNET_PORT>(
            std::stoul(host.substr(colonPos + 1)));
        host = host.substr(0, colonPos);
    } else {
        port = isHttps ? INTERNET_DEFAULT_HTTPS_PORT
                       : INTERNET_DEFAULT_HTTP_PORT;
    }
    return true;
}

Response PostJson(const std::string& url,
                  const std::string& jsonBody,
                  long timeoutMs) {
    Response resp;

    std::string host, path;
    INTERNET_PORT port;
    bool isHttps;

    if (!ParseUrl(url, host, path, port, isHttps)) {
        resp.errorMsg = "Invalid URL";
        return resp;
    }

    HINTERNET hSession = WinHttpOpen(L"TOTP-Demo/1.0",
                                     WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     nullptr, nullptr, 0);
    if (!hSession) {
        resp.errorMsg = "WinHttpOpen failed";
        return resp;
    }

    // 设置超时
    WinHttpSetTimeouts(hSession, timeoutMs, timeoutMs, timeoutMs, timeoutMs);

    // 转换为宽字符
    int wHostLen = MultiByteToWideChar(CP_UTF8, 0, host.c_str(), -1, nullptr, 0);
    std::wstring wHost(wHostLen, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, host.c_str(), -1, &wHost[0], wHostLen);

    HINTERNET hConnect = WinHttpConnect(hSession, wHost.c_str(), port, 0);
    if (!hConnect) {
        resp.errorMsg = "WinHttpConnect failed";
        WinHttpCloseHandle(hSession);
        return resp;
    }

    int wPathLen = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, nullptr, 0);
    std::wstring wPath(wPathLen, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, &wPath[0], wPathLen);

    HINTERNET hRequest = WinHttpOpenRequest(
        hConnect, L"POST", wPath.c_str(), nullptr,
        nullptr, nullptr,
        isHttps ? WINHTTP_FLAG_SECURE : 0);

    if (!hRequest) {
        resp.errorMsg = "WinHttpOpenRequest failed";
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return resp;
    }

    // 强制 TLS 1.2+
    DWORD secureProtocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 |
                            WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    WinHttpSetOption(hRequest, WINHTTP_OPTION_SECURE_PROTOCOLS,
                     &secureProtocols, sizeof(secureProtocols));

    // 设置 Content-Type
    LPCWSTR headers = L"Content-Type: application/json\r\n";
    if (!WinHttpSendRequest(hRequest, headers, lstrlenW(headers),
                            const_cast<char*>(jsonBody.data()),
                            static_cast<DWORD>(jsonBody.size()),
                            static_cast<DWORD>(jsonBody.size()), 0)) {
        resp.errorMsg = "WinHttpSendRequest failed";
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return resp;
    }

    if (!WinHttpReceiveResponse(hRequest, nullptr)) {
        resp.errorMsg = "WinHttpReceiveResponse failed";
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return resp;
    }

    // 读取状态码
    DWORD statusCodeSize = sizeof(resp.statusCode);
    WinHttpQueryHeaders(hRequest,
                        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        nullptr, &resp.statusCode, &statusCodeSize, nullptr);

    // 读取响应体
    std::stringstream ss;
    DWORD bytesRead = 0;
    char buffer[4096];

    while (WinHttpReadData(hRequest, buffer, sizeof(buffer) - 1, &bytesRead)) {
        if (bytesRead == 0) break;
        buffer[bytesRead] = '\0';
        ss << buffer;
    }
    resp.body = ss.str();

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);

    return resp;
}

void PostJsonAsync(const std::string& url,
                   const std::string& jsonBody,
                   std::function<void(const Response&)> callback,
                   long timeoutMs) {
    std::thread([url, jsonBody, callback, timeoutMs]() {
        Response resp = PostJson(url, jsonBody, timeoutMs);
        if (callback) {
            callback(resp);
        }
    }).detach();
}

} // namespace http_client