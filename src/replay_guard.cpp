#include "replay_guard.h"
#include <sqlite3.h>
#include <cassert>
#include <stdexcept>

namespace replay_guard {

    ReplayGuard::ReplayGuard(const std::string& dbPath) {
        int rc = sqlite3_open(dbPath.c_str(), &db_);
        if (rc != SQLITE_OK) {
            throw std::runtime_error("Failed to open SQLite: " +
                                     std::string(sqlite3_errmsg(db_)));
        }
        // 启用 WAL 模式提升并发性能
        sqlite3_exec(db_, "PRAGMA journal_mode=WAL;", nullptr, nullptr, nullptr);
    }

    ReplayGuard::~ReplayGuard() {
        if (db_) sqlite3_close(db_);
    }

    bool ReplayGuard::Init() {
        const char* sql = R"(
        CREATE TABLE IF NOT EXISTS totp_counter (
            user_id TEXT PRIMARY KEY NOT NULL,
            last_step INTEGER NOT NULL DEFAULT 0
        );
    )";
        char* errMsg = nullptr;
        int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &errMsg);
        if (rc != SQLITE_OK) {
            sqlite3_free(errMsg);
            return false;
        }
        return true;
    }

    bool ReplayGuard::TryConsume(const std::string& userId, uint64_t step) {
        // 原子更新：只有当传入的 step 严格大于数据库记录的 last_step 时才更新
        // 这保证了同一个 step 只能被消费一次
        const char* sql = R"(
        INSERT INTO totp_counter (user_id, last_step)
        VALUES (?1, ?2)
        ON CONFLICT(user_id) DO UPDATE SET last_step = excluded.last_step
        WHERE excluded.last_step > totp_counter.last_step;
    )";

        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
            return false;
        }

        sqlite3_bind_text(stmt, 1, userId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, static_cast<sqlite3_int64>(step));

        bool success = false;
        if (sqlite3_step(stmt) == SQLITE_DONE) {
            // 检查是否真的更新了行（changes() > 0 表示插入或更新生效）
            success = (sqlite3_changes(db_) > 0);
        }

        sqlite3_finalize(stmt);
        return success;
    }

} // namespace replay_guard