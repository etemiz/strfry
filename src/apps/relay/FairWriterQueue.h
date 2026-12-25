#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <unordered_map>
#include <variant>

// Each non-empty class gets service within one schedule cycle. Light buckets
// receive twice their priority's heavy share; priorities 3/2/1 receive 3/2/1.
template <typename Message>
class FairWriterQueue {
    static constexpr std::size_t lightDepth = 4;
    struct Slot { bool light; uint8_t priority; };
    static constexpr std::array<Slot, 18> schedule{{
        {true,3}, {true,2}, {true,1}, {false,3}, {true,3}, {true,2},
        {false,2}, {true,3}, {true,1}, {false,1}, {true,3}, {true,2},
        {false,3}, {true,3}, {false,2}, {true,2}, {false,3}, {true,3}
    }};
    struct Bucket {
        std::deque<Message> msgs;
        uint8_t priority = 1;
    };
    std::unordered_map<std::string, Bucket> buckets;
    std::array<std::deque<std::string>, 4> lightQ;
    std::array<std::deque<std::string>, 4> heavyQ;
    std::size_t totalQueued = 0;
    std::size_t nextSlot = 0;

public:
    bool empty() const { return totalQueued == 0; }

    void enqueue(Message &&msg) {
        auto *add = std::get_if<typename Message::AddEvent>(&msg.msg);
        if (!add) return;
        uint8_t priority = add->fairPriority;
        if (priority == 0) priority = 1;
        if (priority > 3) priority = 3;
        std::string key = add->fairKey;
        auto it = buckets.find(key);
        if (it != buckets.end()) {
            it->second.msgs.emplace_back(std::move(msg));
        } else {
            Bucket bucket;
            bucket.priority = priority;
            bucket.msgs.emplace_back(std::move(msg));
            buckets.emplace(key, std::move(bucket));
            lightQ[priority].push_back(std::move(key));
        }
        ++totalQueued;
    }

    std::optional<Message> popNext() {
        // A light bucket can be moved to a heavy slot already visited during
        // this call, so allow a second cycle before reporting no result.
        for (std::size_t attempt = 0; attempt < schedule.size() * 2; ++attempt) {
            const auto slot = schedule[nextSlot];
            nextSlot = (nextSlot + 1) % schedule.size();
            auto &queue = slot.light ? lightQ[slot.priority] : heavyQ[slot.priority];
            while (!queue.empty()) {
                std::string key = std::move(queue.front());
                queue.pop_front();
                auto it = buckets.find(key);
                if (it == buckets.end()) continue;
                auto &bucket = it->second;
                if (slot.light && bucket.msgs.size() > lightDepth) {
                    heavyQ[bucket.priority].push_back(std::move(key));
                    continue;
                }

                std::optional<Message> out;
                while (!bucket.msgs.empty()) {
                    auto *add = std::get_if<typename Message::AddEvent>(&bucket.msgs.front().msg);
                    if (add && add->connState && add->connState->isClosed()) {
                        bucket.msgs.pop_front();
                        --totalQueued;
                        continue;
                    }
                    out.emplace(std::move(bucket.msgs.front()));
                    bucket.msgs.pop_front();
                    --totalQueued;
                    break;
                }
                if (bucket.msgs.empty()) buckets.erase(it);
                else if (bucket.msgs.size() <= lightDepth) lightQ[bucket.priority].push_back(std::move(key));
                else heavyQ[bucket.priority].push_back(std::move(key));
                if (out) return out;
            }
        }
        return std::nullopt;
    }
};
