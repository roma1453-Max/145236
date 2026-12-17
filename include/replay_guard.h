#pragma once
#include <cstdint>
#include <string>

struct sqlite3;

namespace replay_guard {

    class ReplayGuard {
    public:
        explicit ReplayGuard(const std::string& dbPath);
        ~ReplayGuard();

        // 初始化表结构（幂等）
        bool Init();

        // 尝试消费指定用户的某个时间步 step
        // 返回 true 表示该 step 未被使用过（允许通过）
        // 返回 false 表示重放或内部错误
        bool TryConsume(const std::string& userId, uint64_t step);

    private:
        sqlite3* db_{nullptr};
    };

} // namespace replay_guard