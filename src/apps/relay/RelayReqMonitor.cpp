#include "RelayServer.h"

#include "ActiveMonitors.h"



void RelayServer::runReqMonitor(ThreadPool<MsgReqMonitor>::Thread &thr) {
    auto dbChangeWatcher = hoytech::file_change_monitor(dbDir + "/data.mdb");

    dbChangeWatcher.setDebounce(100);

    dbChangeWatcher.run([&](){
        tpReqMonitor.dispatchToAll([]{ return MsgReqMonitor{MsgReqMonitor::DBChange{}}; });
    });


    Decompressor decomp;
    ActiveMonitors monitors;
    uint64_t currEventId = MAX_U64;

    while (1) {
        auto newMsgs = thr.inbox.pop_all();

        auto txn = env.txn_ro();

        uint64_t latestEventId = getMostRecentLevId(txn);
        if (currEventId > latestEventId) currEventId = latestEventId;

        for (auto &newMsg : newMsgs) {
            if (auto msg = std::get_if<MsgReqMonitor::NewSub>(&newMsg.msg)) {
                auto connId = msg->sub.connId;

                env.foreach_Event(txn, [&](auto &ev){
                    if (msg->sub.filterGroup.doesMatch(PackedEventView(ev.buf))) {
                        sendEvent(connId, msg->sub.subId, getEventJson(txn, decomp, ev.primaryKeyId));
                    }

                    return true;
                }, false, msg->sub.latestEventId + 1);

                msg->sub.latestEventId = latestEventId;

                const uint64_t latestEphemeralSeq = ephemeralStore.highWaterMark();
                for (const auto &entry : ephemeralStore.replay(msg->sub.ephemeralPin, latestEphemeralSeq)) {
                    if (hasEventDeletionTombstone(txn, entry->packed())) continue;
                    if (msg->sub.filterGroup.doesMatch(entry->packed())) {
                        sendEvent(connId, msg->sub.subId, entry->jsonStr);
                    }
                }
                msg->sub.latestEphemeralSeq = latestEphemeralSeq;
                msg->sub.ephemeralPin.reset();

                if (!monitors.addSub(txn, std::move(msg->sub), latestEventId, latestEphemeralSeq)) {
                    sendNoticeError(connId, std::string("too many concurrent REQs"));
                }
            } else if (auto msg = std::get_if<MsgReqMonitor::RemoveSub>(&newMsg.msg)) {
                monitors.removeSub(msg->connId, msg->subId);
            } else if (auto msg = std::get_if<MsgReqMonitor::CloseConn>(&newMsg.msg)) {
                monitors.closeConn(msg->connId);
            } else if (auto msg = std::get_if<MsgReqMonitor::RamEvent>(&newMsg.msg)) {
                if (!hasEventDeletionTombstone(txn, msg->entry->packed())) {
                    monitors.processEphemeral(*msg->entry, [&](RecipientList &&recipients, uint64_t){
                        sendEventToBatch(std::move(recipients), std::string(msg->entry->jsonStr));
                    });
                }
                ephemeralStore.completeInFlight();
            } else if (auto msg = std::get_if<MsgReqMonitor::RamDeletionBarrier>(&newMsg.msg)) {
                // Messages later in this same batch must not reuse a pre-deletion
                // snapshot after the writer has received the barrier acknowledgement.
                txn.abort();
                txn = env.txn_ro();
                latestEventId = getMostRecentLevId(txn);
                msg->barrier->done();
            } else if (std::get_if<MsgReqMonitor::DBChange>(&newMsg.msg)) {
                env.foreach_Event(txn, [&](auto &ev){
                    monitors.process(txn, ev, [&](RecipientList &&recipients, uint64_t levId){
                        sendEventToBatch(std::move(recipients), std::string(getEventJson(txn, decomp, levId)));
                    });
                    return true;
                }, false, currEventId + 1);

                currEventId = latestEventId;
            }
        }
    }
}
