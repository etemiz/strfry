#pragma once

#include "DBQuery.h"

#include <array>
#include <cstddef>
#include <deque>
#include <optional>
#include <string>
#include <unordered_map>


struct QueryScheduler : NonCopyable {
    std::function<void(lmdb::txn &txn, const Subscription &sub, uint64_t levId, std::string_view eventPayload)> onEvent;
    std::function<void(lmdb::txn &txn, const Subscription &sub, const std::vector<uint64_t> &levIds)> onEventBatch;
    std::function<void(lmdb::txn &txn, const Subscription &sub)> onEventSliceDone;
    std::function<void(lmdb::txn &txn, const Subscription &sub, const EphemeralStore::EntryPtr &entry)> onEphemeralEvent;
    std::function<void(lmdb::txn &txn, Subscription &sub, uint64_t total)> onComplete;

    EphemeralStore *ephemeralStore;
    std::string addSubError;

    QueryScheduler(EphemeralStore *ephemeralStore_ = nullptr) : ephemeralStore(ephemeralStore_) {}

    // If false, then levIds returned to above callbacks can be stale (because they were deleted)
    // If false, then onEvent's eventPayload will always be ""
    bool ensureExists = true;

    using ConnQueries = flat_hash_map<SubId, DBQuery*>;
    flat_hash_map<uint64_t, ConnQueries> conns; // connId -> subId -> DBQuery*
    std::vector<uint64_t> levIdBatch;

    static bool isLightQuery(const Subscription &sub) {
        if (sub.countOnly) return false;
        if (sub.filterGroup.filters.empty()) return true;
        for (const auto &f : sub.filterGroup.filters) {
            if (f.ids) continue;
            if (f.limit == 0) continue;
            return false;
        }
        return true;
    }

    struct QueryEntry {
        DBQuery *query = nullptr;
        bool light = false;
    };

    struct Bucket {
        std::deque<QueryEntry> light;
        std::deque<QueryEntry> heavy;
        uint8_t priority = 1;
        bool inLight = false;
        bool inHeavy = false;
    };

    struct Slot { bool light; uint8_t priority; };
    static constexpr std::array<Slot, 18> schedule{{
        {true,3}, {true,2}, {true,1}, {false,3}, {true,3}, {true,2},
        {false,2}, {true,3}, {true,1}, {false,1}, {true,3}, {true,2},
        {false,3}, {true,3}, {false,2}, {true,2}, {false,3}, {true,3}
    }};

    std::unordered_map<std::string, Bucket> buckets;
    std::array<std::deque<std::string>, 4> lightQ;
    std::array<std::deque<std::string>, 4> heavyQ;
    std::size_t runningCount = 0;
    std::size_t nextSlot = 0;

    bool empty() const { return runningCount == 0; }

    static uint8_t clampPriority(uint8_t priority) {
        if (priority == 0) return 1;
        if (priority > 3) return 3;
        return priority;
    }

    void queueIfNeeded(const std::string &key, Bucket &bucket) {
        if (!bucket.inLight && !bucket.light.empty()) {
            lightQ[bucket.priority].push_back(key);
            bucket.inLight = true;
        }
        if (!bucket.inHeavy && !bucket.heavy.empty()) {
            heavyQ[bucket.priority].push_back(key);
            bucket.inHeavy = true;
        }
    }

    void enqueueQuery(DBQuery *q) {
        const std::string &key = q->sub.fairKey;
        const uint8_t priority = clampPriority(q->sub.fairPriority);
        auto [it, inserted] = buckets.try_emplace(key);
        auto &bucket = it->second;
        if (inserted) bucket.priority = priority;
        else if (priority > bucket.priority) bucket.priority = priority;
        QueryEntry entry{q, q->fairLight};
        if (q->fairLight) bucket.light.push_back(entry);
        else bucket.heavy.push_back(entry);
        ++runningCount;
        queueIfNeeded(it->first, bucket);
    }

    DBQuery *popNext() {
        for (std::size_t attempt = 0; attempt < schedule.size() * 2; ++attempt) {
            const auto slot = schedule[nextSlot];
            nextSlot = (nextSlot + 1) % schedule.size();
            auto &queue = slot.light ? lightQ[slot.priority] : heavyQ[slot.priority];
            if (queue.empty()) continue;

            std::string key = std::move(queue.front());
            queue.pop_front();
            auto it = buckets.find(key);
            if (it == buckets.end()) continue;

            auto &bucket = it->second;
            if (slot.light) bucket.inLight = false;
            else bucket.inHeavy = false;

            auto &classQueue = slot.light ? bucket.light : bucket.heavy;
            if (classQueue.empty()) {
                if (bucket.light.empty() && bucket.heavy.empty() && !bucket.inLight && !bucket.inHeavy) {
                    buckets.erase(it);
                }
                continue;
            }

            if (bucket.priority != slot.priority) {
                queueIfNeeded(it->first, bucket);
                continue;
            }

            DBQuery *q = classQueue.front().query;
            classQueue.pop_front();
            --runningCount;
            queueIfNeeded(key, bucket);

            if (bucket.light.empty() && bucket.heavy.empty() && !bucket.inLight && !bucket.inHeavy) {
                buckets.erase(it);
            }
            return q;
        }
        return nullptr;
    }

    bool addSub(lmdb::txn &txn, Subscription &&sub) {
        addSubError.clear();
        sub.latestEventId = getMostRecentLevId(txn);

        // Cheap limit check before any ephemeral snapshot work. Replacing an
        // existing subId is always allowed; otherwise reject early when the
        // connection is full.
        auto connIt = conns.find(sub.connId);
        const bool replacing = connIt != conns.end() && connIt->second.find(sub.subId) != connIt->second.end();
        if (!replacing && connIt != conns.end() && connIt->second.size() >= cfg().relay__maxSubsPerConnection) {
            addSubError = "too many concurrent REQs";
            return false;
        }

        if (ephemeralStore) {
            try {
                sub.ephemeralPin = ephemeralStore->pin(
                    &sub.filterGroup,
                    cfg().events__ephemeralMaxQueryCapturedEntries,
                    cfg().events__ephemeralMaxTotalCapturedEntries
                );
                sub.latestEphemeralSeq = sub.ephemeralPin->cutoffSeq;
            } catch (const std::exception &e) {
                addSubError = e.what();
                return false;
            }
        }

        {
            auto *existing = findQuery(sub.connId, sub.subId);
            if (existing) removeSub(sub.connId, sub.subId);
        }

        auto res = conns.try_emplace(sub.connId);
        auto &connQueries = res.first->second;

        if (connQueries.size() >= cfg().relay__maxSubsPerConnection) {
            addSubError = "too many concurrent REQs";
            return false;
        }

        DBQuery *q = new DBQuery(sub);
        q->fairLight = isLightQuery(q->sub);
        if (q->sub.fairKey.empty()) q->sub.fairKey = "conn:" + std::to_string(q->sub.connId);

        connQueries.try_emplace(q->sub.subId, q);
        enqueueQuery(q);

        return true;
    }

    DBQuery *findQuery(uint64_t connId, const SubId &subId) {
        auto f1 = conns.find(connId);
        if (f1 == conns.end()) return nullptr;

        auto f2 = f1->second.find(subId);
        if (f2 == f1->second.end()) return nullptr;

        return f2->second;
    }

    void removeSub(uint64_t connId, const SubId &subId) {
        auto *query = findQuery(connId, subId);
        if (!query) return;
        query->dead = true;
        conns[connId].erase(subId);
        if (conns[connId].empty()) conns.erase(connId);
    }

    void closeConn(uint64_t connId) {
        auto f1 = conns.find(connId);
        if (f1 == conns.end()) return;

        for (auto &[k, v] : f1->second) v->dead = true;

        conns.erase(connId);
    }

    void process(lmdb::txn &txn) {
        if (runningCount == 0) return;

        DBQuery *q = nullptr;
        while ((q = popNext())) {
            if (!q->dead) break;
            delete q;
            q = nullptr;
        }
        if (!q) return;

        auto eventPayloadCursor = lmdb::cursor::open(txn, env.dbi_EventPayload);

        auto persistentCb = [&](const auto &sub, uint64_t levId){
            std::string_view eventPayload;

            if (ensureExists) {
                std::string_view key = lmdb::to_sv<uint64_t>(levId);
                if (!eventPayloadCursor.get(key, eventPayload, MDB_SET_KEY)) return; // If not found, was deleted while scan was paused
            }

            if (onEvent) onEvent(txn, sub, levId, eventPayload);
            if (onEventBatch) levIdBatch.push_back(levId);
        };

        auto ephemeralCb = [&](const auto &sub, const EphemeralStore::EntryPtr &entry){
            if (onEphemeralEvent) onEphemeralEvent(txn, sub, entry);
        };

        bool complete = ephemeralStore
            ? q->processEphemeral(txn, persistentCb, *ephemeralStore, ephemeralCb, cfg().relay__queryTimesliceBudgetMicroseconds, cfg().relay__logging__dbScanPerf)
            : q->process(txn, persistentCb, cfg().relay__queryTimesliceBudgetMicroseconds, cfg().relay__logging__dbScanPerf);

        if (onEventBatch) {
            onEventBatch(txn, q->sub, levIdBatch);
            levIdBatch.clear();
        }
        if (onEventSliceDone) onEventSliceDone(txn, q->sub);

        if (complete) {
            auto connId = q->sub.connId;
            removeSub(connId, q->sub.subId);

            if (onComplete) onComplete(txn, q->sub, q->sentCount());

            delete q;
        } else if (q->dead) {
            delete q;
        } else {
            enqueueQuery(q);
        }
    }
};
