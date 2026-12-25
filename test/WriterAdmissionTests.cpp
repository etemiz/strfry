#include "apps/relay/WriterAdmission.h"

#include <atomic>
#include <cassert>
#include <iostream>
#include <thread>
#include <vector>

using Result = WriterAdmission::Result;
using Reservation = WriterAdmission::Reservation;

int main() {
    WriterAdmission::Limits limits;
    limits.totalEvents = 3;
    limits.totalBytes = 100;
    limits.normalEvents = 2;
    limits.normalBytes = 50;
    limits.highWotEvents = 3;
    limits.highWotBytes = 80;
    limits.localEvents = 1;
    limits.localBytes = 10;
    WriterAdmission admission(limits);

    Reservation a, b, c, extra;
    assert(admission.acquire("normal", 1, 25, a) == Result::Accepted);
    assert(admission.acquire("normal", 1, 25, b) == Result::Accepted);
    assert(admission.acquire("normal", 1, 1, extra) == Result::KeyFull);
    assert(admission.acquire("trusted", 2, 40, c) == Result::Accepted);
    assert(admission.acquire("other", 1, 1, extra) == Result::TotalFull);

    Reservation moved(std::move(a));
    a.reset(); // A moved-from reservation must not release the slot.
    assert(admission.acquire("normal", 1, 1, extra) == Result::TotalFull);
    moved.reset();
    assert(admission.acquire("normal", 1, 26, extra) == Result::KeyFull);
    assert(admission.acquire("other", 1, 36, extra) == Result::TotalFull);
    assert(admission.acquire("other", 1, 35, extra) == Result::Accepted);
    extra.reset();
    c.reset();
    b.reset();

    assert(admission.acquire("local", 3, 11, extra) == Result::KeyFull);
    assert(admission.acquire("local", 3, 10, extra) == Result::Accepted);
    assert(admission.acquire("local", 3, 1, a) == Result::KeyFull);
    extra.reset();

    // Concurrent reservations must never exceed the shared total, and every
    // destruction must return its slot for the next producer.
    limits.totalEvents = 4;
    limits.totalBytes = 4;
    limits.normalEvents = 4;
    limits.normalBytes = 4;
    WriterAdmission concurrent(limits);
    std::atomic<int> active{0};
    std::atomic<bool> exceeded{false};
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i) {
        threads.emplace_back([&] {
            for (int n = 0; n < 5000; ++n) {
                Reservation slot;
                if (concurrent.acquire("shared", 1, 1, slot) == Result::Accepted) {
                    if (++active > 4) exceeded = true;
                    std::this_thread::yield();
                    --active;
                }
            }
        });
    }
    for (auto &thread : threads) thread.join();
    assert(!exceeded);
    std::vector<Reservation> finalSlots(4);
    for (auto &slot : finalSlots) assert(concurrent.acquire("shared", 1, 1, slot) == Result::Accepted);
    assert(concurrent.acquire("shared", 1, 1, extra) == Result::TotalFull);

    std::cout << "Writer admission tests passed\n";
}
