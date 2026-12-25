#include "apps/relay/ConnLimiter.h"

#include <atomic>
#include <cassert>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

int main() {
    ConnLimiter limiter;
    const std::string ip1 = ConnLimiter::ipKey("203.0.113.1");
    const std::string ip2 = ConnLimiter::ipKey("203.0.113.2");
    const std::string pk = "pk:" + std::string(64, 'a');
    const std::string pk2 = "pk:" + std::string(64, 'b');

    auto r = limiter.add(1, ip1, 2);
    assert(r.allowed && r.count == 1);
    r = limiter.add(2, ip1, 2);
    assert(r.allowed && r.count == 2);
    r = limiter.add(3, ip1, 2);
    assert(!r.allowed && r.count == 3);
    limiter.remove(3);
    assert(limiter.countForKey(ip1) == 2);
    assert(limiter.countForKey(ip2) == 0);

    // Moving a connection to its pubkey frees the IP slot and adds the pubkey slot.
    r = limiter.moveToPubkey(1, pk, 1);
    assert(r.allowed && r.found && r.count == 1);
    assert(limiter.countForKey(ip1) == 1);
    assert(limiter.countForKey(pk) == 1);

    // A second connection on the same pubkey is over the high-WoT limit.
    r = limiter.moveToPubkey(2, pk, 1);
    assert(!r.allowed && r.found && r.count == 2);
    assert(limiter.countForKey(ip1) == 0);
    assert(limiter.countForKey(pk) == 2);

    // Moving again to the same key must not double count.
    r = limiter.moveToPubkey(2, pk, 1);
    assert(!r.allowed && r.found && r.count == 2);
    assert(limiter.countForKey(pk) == 2);

    // A different pubkey gets its own bucket.
    r = limiter.add(4, ip2, 2);
    assert(r.allowed);
    r = limiter.moveToPubkey(4, pk2, 1);
    assert(r.allowed && r.count == 1);
    assert(limiter.countForKey(pk2) == 1);

    // Disconnecting decrements the current bucket, not the old IP bucket.
    limiter.remove(1);
    assert(limiter.countForKey(pk) == 1);
    assert(limiter.countForKey(ip1) == 0);
    limiter.remove(2);
    assert(limiter.countForKey(pk) == 0);
    limiter.remove(4);
    assert(limiter.countForKey(pk2) == 0);

    // Unknown connection rekey/remove are no-ops.
    r = limiter.moveToPubkey(99, pk, 1);
    assert(!r.found);
    limiter.remove(99);

    // Zero limits disable enforcement.
    r = limiter.add(10, ip1, 0);
    assert(r.allowed);
    r = limiter.moveToPubkey(10, pk, 0);
    assert(r.allowed);
    limiter.remove(10);

    // Concurrent high-WoT upgrades must never admit more than the pubkey limit.
    ConnLimiter concurrent;
    concurrent.add(1000, ip1, 0);
    std::atomic<int> admitted{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 20; ++i) {
        threads.emplace_back([&, i] {
            uint64_t id = 1001 + i;
            auto added = concurrent.add(id, ConnLimiter::ipKey("198.51.100." + std::to_string(i)), 0);
            assert(added.allowed);
            auto moved = concurrent.moveToPubkey(id, pk, 5);
            if (moved.allowed) admitted++;
        });
    }
    for (auto &thread : threads) thread.join();
    assert(admitted == 5);
    assert(concurrent.countForKey(pk) == 20);
    for (int i = 0; i < 20; ++i) concurrent.remove(1001 + i);
    assert(concurrent.countForKey(pk) == 0);

    std::cout << "Conn limiter tests passed\n";
}
