#include "apps/relay/FairKeyQueue.h"

#include <cassert>
#include <iostream>
#include <string>
#include <vector>

struct Item {
    std::string key;
    uint64_t seq = 0;
    bool fanout = false;
};

int main() {
    {
        FairKeyQueue<Item> q;
        for (int i = 0; i < 3; ++i) q.enqueue(Item{"one", (uint64_t)i, false}, "one", 1);
        for (int i = 0; i < 3; ++i) q.enqueue(Item{"two", (uint64_t)(10 + i), false}, "two", 1);
        for (int i = 0; i < 6; ++i) {
            auto item = q.popNext();
            assert(item);
            assert(item->seq == (uint64_t)(i % 2 ? 10 + i / 2 : i / 2));
        }
        assert(q.empty());
    }

    {
        FairKeyQueue<Item> q;
        for (int i = 0; i < 1000; ++i) {
            q.enqueue(Item{"high", (uint64_t)i, false}, "high", 2);
            q.enqueue(Item{"low", (uint64_t)i, false}, "low", 1);
        }
        int high = 0, low = 0;
        for (int i = 0; i < 300; ++i) {
            auto item = q.popNext();
            assert(item);
            if (item->key == "high") ++high;
            else ++low;
        }
        assert(high > low && low > 0);
    }

    {
        // A continuously busy heavy key must not starve a light key.
        FairKeyQueue<Item> q;
        for (int i = 0; i < 20; ++i) q.enqueue(Item{"heavy", (uint64_t)i, false}, "heavy", 2);
        int heavy = 0, light = 0;
        for (int i = 0; i < 100; ++i) {
            q.enqueue(Item{"normal", (uint64_t)i, false}, "normal", 1);
            auto item = q.popNext();
            assert(item);
            if (item->key == "heavy") ++heavy;
            else ++light;
        }
        assert(heavy > 0 && light > 0);
    }

    {
        // FIFO order survives pushFront and partial work.
        FairKeyQueue<Item> q;
        q.enqueue(Item{"k", 1, false}, "k", 1);
        q.enqueue(Item{"k", 2, false}, "k", 1);
        auto first = q.popNext();
        assert(first && first->seq == 1);
        q.pushFront(Item{"k", 1, false}, "k", 1);
        auto second = q.popNext();
        assert(second && second->seq == 1);
        auto third = q.popNext();
        assert(third && third->seq == 2);
    }

    {
        FairKeyQueue<Item> q;
        q.enqueue(Item{"a", 1, false}, "a", 1);
        q.enqueue(Item{"b", 2, true}, "b", 1);
        q.enqueue(Item{"a", 3, false}, "a", 1);
        size_t removedBytes = 0;
        size_t removed = q.removeWhere(
            [](const Item &i) { return i.key == "a"; },
            [&](const Item &) { ++removedBytes; });
        assert(removed == 2 && removedBytes == 2);
        assert(q.size() == 1);
        auto only = q.popNext();
        assert(only && only->key == "b");
        assert(q.empty());
    }

    {
        FairKeyQueue<Item> q;
        q.enqueue(Item{"a", 10, true}, "a", 1);
        q.enqueue(Item{"b", 5, true}, "b", 1);
        q.enqueue(Item{"b", 7, false}, "b", 1);
        uint64_t oldest = 0;
        bool ok = q.removeOldestWhere(
            [](const Item &i) { return i.fanout; },
            [](const Item &i) { return i.seq; },
            [&](const Item &i) { oldest = i.seq; });
        assert(ok && oldest == 5);
        assert(q.size() == 2);
    }

    {
        // An ordinary reply ahead of a high-priority reply keeps its own
        // priority, and ordinary traffic behind it does not inherit the boost.
        FairKeyQueue<Item> q;
        q.enqueue(Item{"peer", 0, false}, "peer", 1);
        q.enqueue(Item{"shared", 0, false}, "shared", 1);
        q.enqueue(Item{"shared", 1, false}, "shared", 2);
        for (uint64_t i = 2; i < 100; ++i) {
            q.enqueue(Item{"shared", i, false}, "shared", 1);
            q.enqueue(Item{"peer", i, false}, "peer", 1);
        }
        auto peer = q.popNext();
        assert(peer && peer->key == "peer");
        auto ordinary = q.popNext();
        assert(ordinary && ordinary->key == "shared" && ordinary->seq == 0);
        auto trusted = q.popNext();
        assert(trusted && trusted->key == "shared" && trusted->seq == 1);

        int shared = 0, normal = 0;
        for (int i = 0; i < 40; ++i) {
            auto item = q.popNext();
            assert(item);
            if (item->key == "shared") ++shared;
            else ++normal;
        }
        assert(shared == normal);
    }

    {
        // Removing many disconnected keys must not delay a live reply.
        FairKeyQueue<Item> q;
        for (int i = 0; i < 1000; ++i) {
            auto key = "dead-" + std::to_string(i);
            q.enqueue(Item{key, 0, false}, key, 1);
        }
        q.enqueue(Item{"live", 1, false}, "live", 1);
        assert(q.removeWhere([](const Item &i) { return i.key != "live"; },
                             [](const Item &) {}) == 1000);
        auto next = q.popNext();
        assert(next && next->key == "live" && next->seq == 1);
        assert(q.empty());
    }
    {
        // The oldest-fanout eviction path must also clear stale keys.
        FairKeyQueue<Item> q;
        for (int i = 0; i < 100; ++i) {
            auto key = "fanout-" + std::to_string(i);
            q.enqueue(Item{key, (uint64_t)i, true}, key, 1);
        }
        for (int i = 0; i < 100; ++i) {
            assert(q.removeOldestWhere([](const Item &item) { return item.fanout; },
                                       [](const Item &item) { return item.seq; },
                                       [](const Item &) {}));
        }
        q.enqueue(Item{"live", 1, false}, "live", 1);
        auto next = q.popNext();
        assert(next && next->key == "live");
        assert(q.empty());
    }
    {
        // Removing one bucket must preserve another bucket's mixed-priority FIFO.
        FairKeyQueue<Item> q;
        q.enqueue(Item{"gone", 0, false}, "gone", 1);
        q.enqueue(Item{"live", 1, false}, "live", 1);
        q.enqueue(Item{"live", 2, false}, "live", 2);
        assert(q.removeWhere([](const Item &item) { return item.key == "gone"; },
                             [](const Item &) {}) == 1);
        auto a = q.popNext();
        auto b = q.popNext();
        assert(a && b && a->seq == 1 && b->seq == 2);
        assert(q.empty());
    }

    std::cout << "Fair key queue tests passed\n";
    return 0;
}
