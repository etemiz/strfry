#pragma once

#include "DBQuery.h"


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
    std::deque<DBQuery*> running;
    std::vector<uint64_t> levIdBatch;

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

        connQueries.try_emplace(q->sub.subId, q);
        running.push_front(q);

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
        if (running.empty()) return;

        DBQuery *q = running.front();
        running.pop_front();

        if (q->dead) {
            delete q;
            return;
        }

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
        } else {
            running.push_back(q);
        }
    }
};
