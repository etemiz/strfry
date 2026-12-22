#include <negentropy.h>
#include <negentropy/storage/Vector.h>
#include <negentropy/storage/BTreeLMDB.h>
#include <negentropy/storage/SubRange.h>

#include "RelayServer.h"
#include "QueryScheduler.h"


struct NegentropyViews {
    struct MemoryView {
        std::string initialMsg;
        negentropy::storage::Vector storageVector;
        std::vector<uint64_t> levIds;
        uint64_t startTime = hoytech::curr_time_us();
    };

    struct StatelessView {
        Subscription sub;
        uint64_t treeId;
    };

    using UserView = std::variant<MemoryView, StatelessView>;

    using ConnViews = flat_hash_map<SubId, UserView>;
    flat_hash_map<uint64_t, ConnViews> conns; // connId -> subId -> UserView
    uint64_t totalMemoryItems = 0;

    static uint64_t memoryItems(const UserView &userView) {
        if (auto *view = std::get_if<MemoryView>(&userView)) {
            return view->levIds.size() + view->storageVector.items.size();
        }
        return 0;
    }

    bool addMemoryView(uint64_t connId, const SubId &subId, const std::string &initialMsg) {
        {
            auto *existing = findView(connId, subId);
            if (existing) removeView(connId, subId);
        }

        auto res = conns.try_emplace(connId);
        auto &connViews = res.first->second;

        if (connViews.size() >= cfg().relay__maxSubsPerConnection) {
            return false;
        }

        connViews.try_emplace(subId, UserView{ MemoryView{ initialMsg, } });

        return true;
    }

    bool addStatelessView(uint64_t connId, const SubId &subId, Subscription &&sub, uint64_t treeId) {
        {
            auto *existing = findView(connId, subId);
            if (existing) removeView(connId, subId);
        }

        auto res = conns.try_emplace(connId);
        auto &connViews = res.first->second;

        if (connViews.size() >= cfg().relay__maxSubsPerConnection) {
            return false;
        }

        connViews.try_emplace(subId, UserView{ StatelessView{ std::move(sub), treeId, } });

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
        totalMemoryItems -= memoryItems(*view);
        conns[connId].erase(subId);
        if (conns[connId].empty()) conns.erase(connId);
    }

    void closeConn(uint64_t connId) {
        auto f1 = conns.find(connId);
        if (f1 == conns.end()) return;

        for (const auto &[subId, view] : f1->second) {
            totalMemoryItems -= memoryItems(view);
        }

        conns.erase(connId);
    }
};


void RelayServer::runNegentropy(ThreadPool<MsgNegentropy>::Thread &thr) {
    QueryScheduler queries;
    NegentropyViews views;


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

    auto reconcileStateless = [&](uint64_t connId, const SubId &subId, const NostrFilterGroup &filterGroup, uint64_t treeId, const std::string &msg, lmdb::txn &txn) -> bool {
        negentropy::storage::BTreeLMDB storage(txn, negentropyDbi, treeId);

        if (filterGroup.filters.empty() || filterGroup.filters[0].since > filterGroup.filters[0].until) {
            negentropy::storage::Vector emptyStorage;
            emptyStorage.seal();
            return handleReconcile(connId, subId, emptyStorage, msg);
        }

        const auto &f = filterGroup.filters[0];
        negentropy::storage::SubRange subStorage(storage, negentropy::Bound(f.since), negentropy::Bound(f.until == MAX_U64 ? MAX_U64 : f.until + 1));
        return handleReconcile(connId, subId, subStorage, msg);
    };


    queries.ensureExists = false;

    queries.onEventBatch = [&](lmdb::txn &txn, const auto &sub, const std::vector<uint64_t> &levIds){
        auto *userView = views.findView(sub.connId, sub.subId);
        if (!userView) return;

        auto *view = std::get_if<NegentropyViews::MemoryView>(userView);
        if (!view) throw herr("bad variant, expected memory view");

        for (auto levId : levIds) {
            view->levIds.push_back(levId);
        }
        views.totalMemoryItems += levIds.size();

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

        LI << "[" << sub.connId << "] negentropy QUERY matched " << view->levIds.size() << " events in "
           << (hoytech::curr_time_us() - view->startTime) << "us";

        if (view->levIds.size() > cfg().relay__negentropy__maxSyncEvents) {
            LI << "[" << sub.connId << "] negentropy QUERY size exceeded " << cfg().relay__negentropy__maxSyncEvents;

            PROM_INC_RELAY_MSG("NEG-ERR");
            sendToConn(sub.connId, tao::json::to_string(tao::json::value::array({
                "NEG-ERR",
                sub.subId.str(),
                "blocked: too many query results",
                cfg().relay__negentropy__maxSyncEvents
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

        views.totalMemoryItems -= pendingItems - view->storageVector.items.size();

        if (handleReconcile(sub.connId, sub.subId, view->storageVector, view->initialMsg)) {
            view->initialMsg = "";
        }
    };


    while(1) {
        auto newMsgs = queries.running.empty() ? thr.inbox.pop_all() : thr.inbox.pop_all_no_wait();

        auto txn = env.txn_ro();

        for (auto &newMsg : newMsgs) {
            if (auto msg = std::get_if<MsgNegentropy::NegOpen>(&newMsg.msg)) {
                auto connId = msg->sub.connId;
                auto subId = msg->sub.subId;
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
                    if (!views.addStatelessView(connId, subId, std::move(msg->sub), *treeId)) {
                        queries.removeSub(connId, subId);
                        sendNoticeError(connId, std::string("too many concurrent NEG requests"));
                    } else {
                        auto *userView = views.findView(connId, subId);
                        auto *view = userView ? std::get_if<NegentropyViews::StatelessView>(userView) : nullptr;
                        if (view) {
                            reconcileStateless(connId, subId, view->sub.filterGroup, *treeId, msg->negPayload, txn);
                        }
                    }
                } else {
                    if (!queries.addSub(txn, std::move(msg->sub))) {
                        sendNoticeError(connId, queries.addSubError.size() ? queries.addSubError : std::string("too many concurrent REQs"));
                    } else if (!views.addMemoryView(connId, subId, msg->negPayload)) {
                        queries.removeSub(connId, subId);
                        sendNoticeError(connId, std::string("too many concurrent NEG requests"));
                    } else {
                        queries.process(txn);
                    }
                }
            } else if (auto msg = std::get_if<MsgNegentropy::NegMsg>(&newMsg.msg)) {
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

                if (auto *view = std::get_if<NegentropyViews::MemoryView>(userView)) {
                    if (!view->storageVector.sealed) {
                        sendNoticeError(msg->connId, "negentropy error: got NEG-MSG before NEG-OPEN complete");
                        continue;
                    }
                    handleReconcile(msg->connId, msg->subId, view->storageVector, msg->negPayload);
                } else if (auto *view = std::get_if<NegentropyViews::StatelessView>(userView)) {
                    reconcileStateless(msg->connId, msg->subId, view->sub.filterGroup, view->treeId, msg->negPayload, txn);
                }
            } else if (auto msg = std::get_if<MsgNegentropy::NegClose>(&newMsg.msg)) {
                LI << "[" << msg->connId << "] negentropy CLOSE session=" << msg->subId.sv();

                queries.removeSub(msg->connId, msg->subId);
                views.removeView(msg->connId, msg->subId);
            } else if (auto msg = std::get_if<MsgNegentropy::CloseConn>(&newMsg.msg)) {
                queries.closeConn(msg->connId);
                views.closeConn(msg->connId);
            }
        }

        queries.process(txn);

        txn.abort();
    }
}
