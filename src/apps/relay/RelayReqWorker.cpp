#include "RelayServer.h"
#include "QueryScheduler.h"


void RelayServer::runReqWorker(ThreadPool<MsgReqWorker>::Thread &thr) {
    Decompressor decomp;
    QueryScheduler queries(&ephemeralStore);
    const bool batchCompress = cfg().relay__compression__enabled; // fanoutEvents only controls live fanout

    std::vector<std::string> pendingEventFrames;
    size_t pendingEventBytes = 0;
    uint64_t pendingEventConnId = 0;

    auto flushEventFrames = [&](){
        if (pendingEventFrames.empty()) return;
        sendEventList(pendingEventConnId, std::move(pendingEventFrames), batchCompress);
        pendingEventFrames.clear();
        pendingEventBytes = 0;
    };

    auto appendEventFrame = [&](uint64_t connId, const SubId &subId, std::string_view evJson){
        if (!pendingEventFrames.empty() && pendingEventConnId != connId) flushEventFrames();
        pendingEventConnId = connId;

        const size_t frameBytes = 13 + subId.sv().size() + evJson.size();
        if (!pendingEventFrames.empty() &&
            (pendingEventFrames.size() >= kMaxEventListFrames ||
             pendingEventBytes + frameBytes > kMaxEventListBytes)) {
            flushEventFrames();
        }

        pendingEventFrames.push_back(makeEventReply(subId, evJson));
        pendingEventBytes += frameBytes;
    };

    queries.onEvent = [&](lmdb::txn &txn, const auto &sub, uint64_t levId, std::string_view eventPayload){
        if (sub.countOnly) return;
        appendEventFrame(sub.connId, sub.subId, decodeEventPayload(txn, decomp, eventPayload, nullptr, nullptr));
    };

    queries.onEphemeralEvent = [&](lmdb::txn &, const auto &sub, const EphemeralStore::EntryPtr &entry){
        if (sub.countOnly) return;
        appendEventFrame(sub.connId, sub.subId, entry->jsonStr);
    };

    queries.onEventSliceDone = [&](lmdb::txn &, const Subscription &){
        flushEventFrames();
    };

    queries.onComplete = [&](lmdb::txn &, Subscription &sub, uint64_t total){
        if (sub.countOnly) {
            bool limited = false;

            if (total > cfg().relay__maxFilterLimitCount) {
                total = cfg().relay__maxFilterLimitCount;
                limited = true;
            }

            tao::json::value countBody = tao::json::value({
                { "count", total },
            });

            if (limited) countBody["limited"] = true;

            sendToConn(sub.connId, tao::json::to_string(tao::json::value::array({ "COUNT", sub.subId.str(), countBody })));
        } else {
            PROM_INC_RELAY_MSG("EOSE");
            sendToConn(sub.connId, tao::json::to_string(tao::json::value::array({ "EOSE", sub.subId.str() })));
            tpReqMonitor.dispatch(sub.connId, MsgReqMonitor{MsgReqMonitor::NewSub{std::move(sub)}});
        }
    };

    auto removeSub = [&](uint64_t connId, const SubId &subId, std::string error, std::string fairKey, uint8_t fairPriority) {
        queries.removeSub(connId, subId);
        tpReqMonitor.dispatch(connId, MsgReqMonitor{MsgReqMonitor::RemoveSub{connId, subId, std::move(error), std::move(fairKey), fairPriority}});
    };

    while(1) {
        auto newMsgs = queries.empty() ? thr.inbox.pop_all() : thr.inbox.pop_all_no_wait();

        auto txn = env.txn_ro();

        for (auto &newMsg : newMsgs) {
            if (auto msg = std::get_if<MsgReqWorker::NewSub>(&newMsg.msg)) {
                auto connId = msg->sub.connId;
                auto subId = msg->sub.subId;
                auto fairKey = msg->sub.fairKey;
                auto fairPriority = msg->sub.fairPriority;
                if (!queries.addSub(txn, std::move(msg->sub))) {
                    removeSub(connId, subId, std::move(queries.addSubError), std::move(fairKey), fairPriority);
                }

                queries.process(txn);
            } else if (auto msg = std::get_if<MsgReqWorker::RemoveSub>(&newMsg.msg)) {
                removeSub(msg->connId, msg->subId, std::move(msg->error), std::move(msg->fairKey), msg->fairPriority);
            } else if (auto msg = std::get_if<MsgReqWorker::CloseConn>(&newMsg.msg)) {
                queries.closeConn(msg->connId);
                tpReqMonitor.dispatch(msg->connId, MsgReqMonitor{MsgReqMonitor::CloseConn{msg->connId, std::move(msg->fairKey), msg->fairPriority}});
            }
        }

        queries.process(txn);

        txn.abort();
    }
}
