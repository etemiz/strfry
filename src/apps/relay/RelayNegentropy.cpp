#include <negentropy.h>
#include <negentropy/storage/Vector.h>
#include <negentropy/storage/BTreeLMDB.h>
#include <negentropy/storage/SubRange.h>

#include "RelayServer.h"
#include "FairKeyQueue.h"
#include "QueryScheduler.h"


struct NegentropyViews {
    static constexpr uint64_t kMaxItemsPerConn = 200'000;
    static constexpr uint64_t kMaxItemsPerConnHighWot = 500'000;
    static constexpr size_t kMaxMemoryViewsPerConn = 8;
    static constexpr uint64_t kIdleTimeoutUs = 60'000'000;

    struct MemoryView {
        std::string initialMsg;
        negentropy::storage::Vector storageVector;
        std::vector<uint64_t> levIds;
        uint64_t startTime = hoytech::curr_time_us();
        uint64_t lastActivity = hoytech::curr_time_us();
        uint64_t maxSyncEvents = 0;
    };

    struct StatelessView {
        Subscription sub;
        uint64_t treeId;
        uint64_t lastActivity = hoytech::curr_time_us();
        uint64_t maxSyncEvents = 0;
    };

    using UserView = std::variant<MemoryView, StatelessView>;
    using ConnViews = flat_hash_map<SubId, UserView>;

    struct ConnState {
        uint64_t memoryItems = 0;
        size_t memoryViews = 0;
        bool highWot = false;
        uint64_t lastActivity = 0;
    };

    flat_hash_map<uint64_t, ConnViews> conns; // connId -> subId -> UserView
    flat_hash_map<uint64_t, ConnState> connStates;
    uint64_t totalMemoryItems = 0;

    static uint64_t memoryItems(const UserView &userView) {
        if (auto *view = std::get_if<MemoryView>(&userView)) {
            return view->levIds.size() + view->storageVector.items.size();
        }
        return 0;
    }

    static uint64_t lastActivityOf(const UserView &userView) {
        if (auto *view = std::get_if<MemoryView>(&userView)) return view->lastActivity;
        return std::get<StatelessView>(userView).lastActivity;
    }

    void touch(uint64_t connId) {
        connStates[connId].lastActivity = hoytech::curr_time_us();
    }

    bool addMemoryView(uint64_t connId, const SubId &subId, const std::string &initialMsg, bool highWot, uint64_t maxSyncEvents) {
        {
            auto *existing = findView(connId, subId);
            if (existing) removeView(connId, subId);
        }

        auto res = conns.try_emplace(connId);
        auto &connViews = res.first->second;

        if (connViews.size() >= cfg().relay__maxSubsPerConnection) {
            if (res.second) conns.erase(res.first);
            return false;
        }

        auto &state = connStates[connId];
        if (state.memoryViews >= kMaxMemoryViewsPerConn) return false;

        connViews.try_emplace(subId, UserView{ MemoryView{ initialMsg, {}, {}, hoytech::curr_time_us(), hoytech::curr_time_us(), maxSyncEvents } });
        state.memoryViews++;
        state.highWot = highWot;
        state.lastActivity = hoytech::curr_time_us();

        return true;
    }

    bool addStatelessView(uint64_t connId, const SubId &subId, Subscription &&sub, uint64_t treeId, bool highWot, uint64_t maxSyncEvents) {
        {
            auto *existing = findView(connId, subId);
            if (existing) removeView(connId, subId);
        }

        auto res = conns.try_emplace(connId);
        auto &connViews = res.first->second;

        if (connViews.size() >= cfg().relay__maxSubsPerConnection) {
            if (res.second) conns.erase(res.first);
            return false;
        }

        connViews.try_emplace(subId, UserView{ StatelessView{ std::move(sub), treeId, hoytech::curr_time_us(), maxSyncEvents } });
        auto &state = connStates[connId];
        state.highWot = highWot;
        state.lastActivity = hoytech::curr_time_us();

        return true;
    }

    UserView *findView(uint64_t connId, const SubId &subId) {
        auto f1 = conns.find(connId);
        if (f1 == conns.end()) return nullptr;

        auto f2 = f1->second.find(subId);
        if (f2 == f1->second.end()) return nullptr;

        return &f2->second;
    }

    void removeView(uint64_t connId, const SubId &subId) {
        auto *view = findView(connId, subId);
        if (!view) return;

        const bool isMemory = std::get_if<MemoryView>(view) != nullptr;
        const uint64_t items = memoryItems(*view);
        totalMemoryItems -= items;

        auto csIt = connStates.find(connId);
        if (csIt != connStates.end() && isMemory) {
            if (csIt->second.memoryItems >= items) csIt->second.memoryItems -= items;
            else csIt->second.memoryItems = 0;
            if (csIt->second.memoryViews > 0) csIt->second.memoryViews--;
        }

        conns[connId].erase(subId);
        if (conns[connId].empty()) {
            conns.erase(connId);
            connStates.erase(connId);
        }
    }

    void closeConn(uint64_t connId) {
        auto f1 = conns.find(connId);
        if (f1 == conns.end()) return;

        for (const auto &[subId, view] : f1->second) {
            totalMemoryItems -= memoryItems(view);
        }

        conns.erase(f1);
        connStates.erase(connId);
    }

    size_t expireIdle(QueryScheduler &queries, uint64_t timeoutUs) {
        const uint64_t now = hoytech::curr_time_us();
        std::vector<std::pair<uint64_t, SubId>> expired;

        for (const auto &[connId, connViews] : conns) {
            for (const auto &[subId, view] : connViews) {
                const uint64_t last = lastActivityOf(view);
                if (now > last && now - last > timeoutUs) expired.emplace_back(connId, subId);
            }
        }

        for (const auto &[connId, subId] : expired) {
            LI << "[" << connId << "] negentropy idle session expired session=" << subId.sv();
            queries.removeSub(connId, subId);
            removeView(connId, subId);
        }

        return expired.size();
    }
};


void RelayServer::runNegentropy(ThreadPool<MsgNegentropy>::Thread &thr) {
    QueryScheduler queries;
    NegentropyViews views;

    auto closeSession = [&](uint64_t connId, const SubId &subId, const std::string &error) {
        queries.removeSub(connId, subId);
        views.removeView(connId, subId);
        if (error.empty()) return;
        PROM_INC_RELAY_MSG("NEG-ERR");
        sendToConn(connId, tao::json::to_string(tao::json::value::array({"NEG-ERR", subId.str(), error})));
    };

    auto closeAllSessions = [&]() {
        std::vector<std::pair<uint64_t, SubId>> sessions;
        for (const auto &[connId, connViews] : views.conns) {
            for (const auto &[subId, view] : connViews) sessions.emplace_back(connId, subId);
        }
        for (const auto &[connId, subId] : sessions) closeSession(connId, subId, "negentropy disabled");
    };


    auto handleReconcile = [&](uint64_t connId, const SubId &subId, negentropy::StorageBase &storage, const std::string &msg) -> bool {
        std::string resp;

        try {
            Negentropy ne(storage, 500'000);
            resp = ne.reconcile(msg);
        } catch (std::exception &e) {
            LI << "[" << connId << "] Error parsing negentropy message: " << e.what();

            PROM_INC_RELAY_MSG("NEG-ERR");
            sendToConn(connId, tao::json::to_string(tao::json::value::array({
                "NEG-ERR",
                subId.str(),
                "PROTOCOL-ERROR"
            })));

            views.removeView(connId, subId);
            return false;
        }

        LI << "[" << connId << "] negentropy SEND session=" << subId.sv() << " bytesOut=" << resp.size();

        PROM_INC_RELAY_MSG("NEG-MSG");
        sendToConn(connId, tao::json::to_string(tao::json::value::array({
            "NEG-MSG",
            subId.str(),
            to_hex(resp)
        })));
        return true;
    };

    auto reconcileStateless = [&](uint64_t connId, const SubId &subId, const NostrFilterGroup &filterGroup, uint64_t treeId, const std::string &msg, lmdb::txn &txn, uint64_t maxSyncEvents) -> bool {
        negentropy::storage::BTreeLMDB storage(txn, negentropyDbi, treeId);

        if (filterGroup.filters.empty() || filterGroup.filters[0].since > filterGroup.filters[0].until) {
            negentropy::storage::Vector emptyStorage;
            emptyStorage.seal();
            return handleReconcile(connId, subId, emptyStorage, msg);
        }

        const auto &f = filterGroup.filters[0];
        negentropy::storage::SubRange subStorage(storage, negentropy::Bound(f.since), negentropy::Bound(f.until == MAX_U64 ? MAX_U64 : f.until + 1));

        const uint64_t effectiveMaxSyncEvents = maxSyncEvents
            ? maxSyncEvents
            : (uint64_t)cfg().relay__negentropy__maxSyncEvents;
        if (subStorage.size() > effectiveMaxSyncEvents) {
            LI << "[" << connId << "] negentropy QUERY size exceeded " << effectiveMaxSyncEvents << " (stateless)";

            PROM_INC_RELAY_MSG("NEG-ERR");
            sendToConn(connId, tao::json::to_string(tao::json::value::array({
                "NEG-ERR",
                subId.str(),
                "blocked: too many query results",
                effectiveMaxSyncEvents
            })));

            views.removeView(connId, subId);
            return false;
        }

        return handleReconcile(connId, subId, subStorage, msg);
    };


    queries.ensureExists = false;
    FairKeyQueue<MsgNegentropy> fairQueue;

    queries.onEventBatch = [&](lmdb::txn &txn, const auto &sub, const std::vector<uint64_t> &levIds){
        auto *userView = views.findView(sub.connId, sub.subId);
        if (!userView) return;

        auto *view = std::get_if<NegentropyViews::MemoryView>(userView);
        if (!view) throw herr("bad variant, expected memory view");

        for (auto levId : levIds) {
            view->levIds.push_back(levId);
        }
        view->lastActivity = hoytech::curr_time_us();
        views.totalMemoryItems += levIds.size();

        auto &connState = views.connStates[sub.connId];
        connState.memoryItems += levIds.size();
        connState.lastActivity = view->lastActivity;

        const uint64_t maxConnBuffered = connState.highWot
            ? NegentropyViews::kMaxItemsPerConnHighWot : NegentropyViews::kMaxItemsPerConn;
        if (maxConnBuffered > 0 && connState.memoryItems > maxConnBuffered) {
            LI << "[" << sub.connId << "] negentropy QUERY connection buffer limit exceeded " << maxConnBuffered;

            PROM_INC_RELAY_MSG("NEG-ERR");
            sendToConn(sub.connId, tao::json::to_string(tao::json::value::array({
                "NEG-ERR",
                sub.subId.str(),
                "blocked: connection sync buffer full, retry later"
            })));

            views.removeView(sub.connId, sub.subId);
            queries.removeSub(sub.connId, sub.subId);
            return;
        }

        const uint64_t maxBuffered = (uint64_t)cfg().relay__negentropy__maxBufferedEvents;
        if (maxBuffered > 0 && views.totalMemoryItems > maxBuffered) {
            LI << "[" << sub.connId << "] negentropy QUERY buffered event limit exceeded " << maxBuffered;

            PROM_INC_RELAY_MSG("NEG-ERR");
            sendToConn(sub.connId, tao::json::to_string(tao::json::value::array({
                "NEG-ERR",
                sub.subId.str(),
                "blocked: relay sync buffer full, retry later"
            })));

            views.removeView(sub.connId, sub.subId);
            queries.removeSub(sub.connId, sub.subId);
        }
    };

    queries.onComplete = [&](lmdb::txn &txn, Subscription &sub, uint64_t){
        auto *userView = views.findView(sub.connId, sub.subId);
        if (!userView) return;

        auto *view = std::get_if<NegentropyViews::MemoryView>(userView);
        if (!view) throw herr("bad variant, expected memory view");

        const uint64_t matchedItems = view->levIds.size();
        PrometheusMetrics::getInstance().negQueries.fetch_add(1, std::memory_order_relaxed);
        PrometheusMetrics::getInstance().negEventsTotal.fetch_add(matchedItems, std::memory_order_relaxed);
        PrometheusMetrics::getInstance().negQuerySeconds.observe((hoytech::curr_time_us() - view->startTime) / 1e6);

        LI << "[" << sub.connId << "] negentropy QUERY matched " << view->levIds.size() << " events in "
           << (hoytech::curr_time_us() - view->startTime) << "us";

        const uint64_t maxSyncEvents = view->maxSyncEvents
            ? view->maxSyncEvents
            : cfg().relay__negentropy__maxSyncEvents;

        if (view->levIds.size() > maxSyncEvents) {
            LI << "[" << sub.connId << "] negentropy QUERY size exceeded " << maxSyncEvents;

            PROM_INC_RELAY_MSG("NEG-ERR");
            sendToConn(sub.connId, tao::json::to_string(tao::json::value::array({
                "NEG-ERR",
                sub.subId.str(),
                "blocked: too many query results",
                maxSyncEvents
            })));

            views.removeView(sub.connId, sub.subId);
            return;
        }

        std::sort(view->levIds.begin(), view->levIds.end());

        const size_t pendingItems = view->levIds.size();

        for (auto levId : view->levIds) {
            try {
                auto ev = lookupEventByLevId(txn, levId);
                PackedEventView packed(ev.buf);
                view->storageVector.insert(packed.created_at(), packed.id());
            } catch (std::exception &) {
                // levId was deleted when query was paused
            }
        }

        view->levIds.clear();
        view->levIds.shrink_to_fit();

        view->storageVector.seal();

        const uint64_t newItems = view->storageVector.items.size();
        const uint64_t removedItems = pendingItems >= newItems ? pendingItems - newItems : 0;
        views.totalMemoryItems -= removedItems;

        auto csIt = views.connStates.find(sub.connId);
        if (csIt != views.connStates.end()) {
            if (csIt->second.memoryItems >= removedItems) csIt->second.memoryItems -= removedItems;
            else csIt->second.memoryItems = 0;
            csIt->second.lastActivity = hoytech::curr_time_us();
        }
        view->lastActivity = hoytech::curr_time_us();

        if (handleReconcile(sub.connId, sub.subId, view->storageVector, view->initialMsg)) {
            std::string().swap(view->initialMsg);
            views.touch(sub.connId);
        }
    };


    while(1) {
        {
            auto drained = (fairQueue.empty() && queries.empty()) ? thr.inbox.pop_all() : thr.inbox.pop_all_no_wait();
            for (auto &m : drained) {
                std::string key;
                uint8_t priority = 1;
                uint64_t connId = 0;
                if (auto *msg = std::get_if<MsgNegentropy::NegOpen>(&m.msg)) {
                    connId = msg->sub.connId;
                    key = msg->sub.fairKey.empty() ? msg->fairKey : msg->sub.fairKey;
                    priority = msg->sub.fairKey.empty() ? msg->fairPriority : msg->sub.fairPriority;
                } else if (auto *msg = std::get_if<MsgNegentropy::NegMsg>(&m.msg)) {
                    connId = msg->connId;
                    key = msg->fairKey;
                    priority = msg->fairPriority;
                } else if (auto *msg = std::get_if<MsgNegentropy::NegClose>(&m.msg)) {
                    connId = msg->connId;
                    key = msg->fairKey;
                    priority = msg->fairPriority;
                } else if (auto *msg = std::get_if<MsgNegentropy::CloseConn>(&m.msg)) {
                    connId = msg->connId;
                    key = msg->fairKey;
                    priority = msg->fairPriority;
                } else {
                    key = "global";
                    priority = 3;
                }
                if (key.empty()) key = connId ? "conn:" + std::to_string(connId) : "global";
                fairQueue.enqueue(std::move(m), std::move(key), priority);
            }
        }

        std::vector<MsgNegentropy> newMsgs;
        if (auto next = fairQueue.popNext()) newMsgs.push_back(std::move(*next));

        auto txn = env.txn_ro();

        for (auto &newMsg : newMsgs) {
            if (auto msg = std::get_if<MsgNegentropy::NegOpen>(&newMsg.msg)) {
                auto connId = msg->sub.connId;
                auto subId = msg->sub.subId;
                if (!cfg().relay__negentropy__enabled) {
                    closeSession(connId, subId, "negentropy disabled");
                    continue;
                }
                std::optional<uint64_t> treeId;

                env.foreach_NegentropyFilter(txn, [&](auto &f){
                    if (f.filter() == msg->filterStr) {
                        treeId = f.primaryKeyId;
                        return false;
                    }
                    return true;
                });

                queries.removeSub(connId, subId);
                views.removeView(connId, subId);

                LI << "[" << connId << "] negentropy NEW session=" << subId.sv() << " bytesIn=" << msg->negPayload.size() << " tree=" << (treeId ? std::to_string(*treeId) : "NONE");

                if (treeId) {
                    if (!views.addStatelessView(connId, subId, std::move(msg->sub), *treeId, msg->highWot, msg->maxSyncEvents)) {
                        queries.removeSub(connId, subId);
                        PROM_INC_RELAY_MSG("NEG-ERR");
                        sendToConn(connId, tao::json::to_string(tao::json::value::array({
                            "NEG-ERR", subId.str(), "blocked: too many concurrent NEG requests"
                        })));
                    } else {
                        auto *userView = views.findView(connId, subId);
                        auto *view = userView ? std::get_if<NegentropyViews::StatelessView>(userView) : nullptr;
                        if (view) {
                            reconcileStateless(connId, subId, view->sub.filterGroup, *treeId, msg->negPayload, txn, view->maxSyncEvents);
                        }
                    }
                } else {
                    if (!queries.addSub(txn, std::move(msg->sub))) {
                        PROM_INC_RELAY_MSG("NEG-ERR");
                        sendToConn(connId, tao::json::to_string(tao::json::value::array({
                            "NEG-ERR", subId.str(),
                            queries.addSubError.size() ? queries.addSubError : std::string("too many concurrent REQs")
                        })));
                    } else if (!views.addMemoryView(connId, subId, msg->negPayload, msg->highWot, msg->maxSyncEvents)) {
                        queries.removeSub(connId, subId);
                        PROM_INC_RELAY_MSG("NEG-ERR");
                        sendToConn(connId, tao::json::to_string(tao::json::value::array({
                            "NEG-ERR", subId.str(), "blocked: too many concurrent NEG requests"
                        })));
                    } else {
                        queries.process(txn);
                    }
                }
            } else if (auto msg = std::get_if<MsgNegentropy::NegMsg>(&newMsg.msg)) {
                if (!cfg().relay__negentropy__enabled) {
                    closeSession(msg->connId, msg->subId, "negentropy disabled");
                    continue;
                }
                auto *userView = views.findView(msg->connId, msg->subId);
                if (!userView) {
                    PROM_INC_RELAY_MSG("NEG-ERR");
                    sendToConn(msg->connId, tao::json::to_string(tao::json::value::array({
                        "NEG-ERR",
                        msg->subId.str(),
                        "closed: unknown subscription handle"
                    })));

                    continue;
                }

                LI << "[" << msg->connId << "] negentropy RECV session=" << msg->subId.sv() << " bytesIn=" << msg->negPayload.size();
                views.touch(msg->connId);
                if (auto *view = std::get_if<NegentropyViews::MemoryView>(userView)) {
                    view->lastActivity = hoytech::curr_time_us();
                    if (!view->storageVector.sealed) {
                        closeSession(msg->connId, msg->subId, "negentropy error: got NEG-MSG before NEG-OPEN complete");
                        continue;
                    }
                    handleReconcile(msg->connId, msg->subId, view->storageVector, msg->negPayload);
                } else if (auto *view = std::get_if<NegentropyViews::StatelessView>(userView)) {
                    view->lastActivity = hoytech::curr_time_us();
                    reconcileStateless(msg->connId, msg->subId, view->sub.filterGroup, view->treeId, msg->negPayload, txn, view->maxSyncEvents);
                }
            } else if (auto msg = std::get_if<MsgNegentropy::NegClose>(&newMsg.msg)) {
                LI << "[" << msg->connId << "] negentropy CLOSE session=" << msg->subId.sv();

                closeSession(msg->connId, msg->subId, msg->error);
            } else if (auto msg = std::get_if<MsgNegentropy::CloseConn>(&newMsg.msg)) {
                queries.closeConn(msg->connId);
                views.closeConn(msg->connId);
            } else if (std::get_if<MsgNegentropy::Expire>(&newMsg.msg)) {
                if (cfg().relay__negentropy__enabled) views.expireIdle(queries, NegentropyViews::kIdleTimeoutUs);
                else closeAllSessions();
            } else if (std::get_if<MsgNegentropy::Disable>(&newMsg.msg)) {
                closeAllSessions();
            }
        }

        queries.process(txn);

        txn.abort();
    }
}
