#pragma once
#include <string>
#include <functional>

namespace http_client {

    struct Response {
        long statusCode{0};
        std::string body;
        std::string errorMsg;
    };

    // 发送 HTTPS POST 请求，JSON 格式
    Response PostJson(const std::string& url,
                      const std::string& jsonBody,
                      long timeoutMs = 5000);

    // 异步版本（回调模式）
    void PostJsonAsync(const std::string& url,
                       const std::string& jsonBody,
                       std::function<void(const Response&)> callback,
                       long timeoutMs = 8000);

} // namespace http_client