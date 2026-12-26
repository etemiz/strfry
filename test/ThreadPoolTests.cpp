#include <atomic>
#include <cassert>
#include <cstdint>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>

static std::runtime_error herr(const char *message) { return std::runtime_error(message); }
static void setThreadName(const char *) {}

#include "ThreadPool.h"

int main() {
    // A worker can broadcast immediately, before init has started the other
    // workers. Every target inbox must already exist in that situation.
    for (int iteration = 0; iteration < 100; ++iteration) {
        ThreadPool<int> pool;
        std::atomic<int> received{0};
        pool.init("test", 8, [&](auto &thread) {
            assert(pool.pool.size() == 8);
            if (thread.id == 0) pool.dispatchToAll([] { return 42; });
            if (thread.inbox.shift() == 42) ++received;
        });
        pool.join();
        assert(received.load() == 8);
    }
    std::cout << "Thread pool tests passed\n";
}
