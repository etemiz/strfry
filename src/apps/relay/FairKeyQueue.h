#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>

// Weighted, per-key FIFO scheduler. Buckets with <= lightDepth items are
// scheduled as light buckets; deeper buckets are scheduled as heavy buckets.
// Priorities 3/2/1 receive 3/2/1 shares, and light buckets receive twice the
// heavy share (the same ratio as FairWriterQueue). A bucket uses the priority
// of its front item so clients sharing a key do not inherit each other's priority.
template <typename Item>
class FairKeyQueue {
public:
    static constexpr std::size_t lightDepth = 4;
    struct Slot { bool light; uint8_t priority; };
    static constexpr std::array<Slot, 18> schedule{{
        {true,3}, {true,2}, {true,1}, {false,3}, {true,3}, {true,2},
        {false,2}, {true,3}, {true,1}, {false,1}, {true,3}, {true,2},
        {false,3}, {true,3}, {false,2}, {true,2}, {false,3}, {true,3}
    }};

private:
    struct Entry {
        Item item;
        uint8_t priority;
    };

    struct Bucket {
        std::deque<Entry> msgs;
        bool scheduled = false;
    };

    std::unordered_map<std::string, Bucket> buckets;
    std::array<std::deque<std::string>, 4> lightQ;
    std::array<std::deque<std::string>, 4> heavyQ;
    std::size_t totalQueued = 0;
    std::size_t nextSlot = 0;

    static uint8_t clampPriority(uint8_t priority) {
        if (priority == 0) return 1;
        if (priority > 3) return 3;
        return priority;
    }

    void queueIfNeeded(const std::string &key, Bucket &bucket) {
        if (bucket.msgs.empty() || bucket.scheduled) return;
        auto &queues = bucket.msgs.size() <= lightDepth ? lightQ : heavyQ;
        queues[bucket.msgs.front().priority].push_back(key);
        bucket.scheduled = true;
    }

    // Removal can empty a bucket while its scheduling key is still queued.
    // Remove those keys immediately so future work is not delayed by tombstones.
    void pruneRemovedKeys() {
        auto prune = [&](auto &queues) {
            for (auto &queue : queues) {
                std::erase_if(queue, [&](const std::string &key) {
                    return buckets.find(key) == buckets.end();
                });
            }
        };
        prune(lightQ);
        prune(heavyQ);
    }

public:
    bool empty() const { return totalQueued == 0; }
    std::size_t size() const { return totalQueued; }

    void enqueue(Item &&item, std::string key, uint8_t priority) {
        auto it = buckets.try_emplace(key).first;
        auto &bucket = it->second;
        bucket.msgs.push_back(Entry{std::move(item), clampPriority(priority)});
        ++totalQueued;
        queueIfNeeded(it->first, bucket);
    }

    // Reinsert a partially processed item at the front of its key's FIFO.
    void pushFront(Item &&item, const std::string &key, uint8_t priority) {
        auto it = buckets.try_emplace(key).first;
        auto &bucket = it->second;
        bucket.msgs.push_front(Entry{std::move(item), clampPriority(priority)});
        ++totalQueued;
        queueIfNeeded(it->first, bucket);
    }

    std::optional<Item> popNext() {
        while (totalQueued != 0) {
            const auto slot = schedule[nextSlot];
            nextSlot = (nextSlot + 1) % schedule.size();
            auto &queue = slot.light ? lightQ[slot.priority] : heavyQ[slot.priority];
            if (queue.empty()) continue;

            std::string key = std::move(queue.front());
            queue.pop_front();
            auto it = buckets.find(key);
            if (it == buckets.end()) continue;

            auto &bucket = it->second;
            bucket.scheduled = false;
            // Depth or the front item may have changed since this key was
            // scheduled. Each key can only move once within this pop call.
            if (slot.priority != bucket.msgs.front().priority ||
                slot.light != (bucket.msgs.size() <= lightDepth)) {
                queueIfNeeded(key, bucket);
                continue;
            }

            Item item = std::move(bucket.msgs.front().item);
            bucket.msgs.pop_front();
            --totalQueued;

            if (bucket.msgs.empty()) buckets.erase(it);
            else queueIfNeeded(key, bucket);

            return item;
        }
        return std::nullopt;
    }

    // Remove matching items from all buckets. The callback runs before the
    // item is destroyed, so callers can update pending byte accounting.
    template <typename Pred, typename RemovedCb>
    std::size_t removeWhere(Pred pred, RemovedCb removedCb) {
        std::size_t removed = 0;
        bool removedBucket = false;
        for (auto it = buckets.begin(); it != buckets.end(); ) {
            auto &bucket = it->second;
            for (auto mit = bucket.msgs.begin(); mit != bucket.msgs.end(); ) {
                if (pred(mit->item)) {
                    removedCb(mit->item);
                    mit = bucket.msgs.erase(mit);
                    --totalQueued;
                    ++removed;
                } else {
                    ++mit;
                }
            }
            if (bucket.msgs.empty()) {
                it = buckets.erase(it);
                removedBucket = true;
                continue;
            }
            ++it;
        }
        if (removedBucket) pruneRemovedKeys();
        return removed;
    }

    // Remove the matching item with the lowest caller-supplied order value.
    // Used for old fanout shedding without scanning the whole outbox in normal
    // operation.
    template <typename Pred, typename OrderFn, typename RemovedCb>
    bool removeOldestWhere(Pred pred, OrderFn orderFn, RemovedCb removedCb) {
        bool found = false;
        uint64_t bestOrder = 0;
        std::string bestKey;
        std::size_t bestIndex = 0;

        for (const auto &[key, bucket] : buckets) {
            std::size_t index = 0;
            for (const auto &entry : bucket.msgs) {
                const auto &item = entry.item;
                if (pred(item)) {
                    const uint64_t itemOrder = orderFn(item);
                    if (!found || itemOrder < bestOrder) {
                        found = true;
                        bestOrder = itemOrder;
                        bestKey = key;
                        bestIndex = index;
                    }
                }
                ++index;
            }
        }

        if (!found) return false;

        auto it = buckets.find(bestKey);
        if (it == buckets.end()) return false;
        auto &bucket = it->second;
        if (bestIndex >= bucket.msgs.size()) return false;

        auto mit = bucket.msgs.begin() + static_cast<std::ptrdiff_t>(bestIndex);
        removedCb(mit->item);
        bucket.msgs.erase(mit);
        --totalQueued;

        if (bucket.msgs.empty()) {
            buckets.erase(it);
            pruneRemovedKeys();
        }
        return true;
    }
};
