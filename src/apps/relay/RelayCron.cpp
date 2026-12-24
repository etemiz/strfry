#include <hoytech/timer.h>

#include "RelayServer.h"


void RelayServer::runCron() {
    hoytech::timer cron;

    cron.setupCb = []{ setThreadName("cron"); };


    // Delete expired events

    cron.repeat(9 * 1'000'000UL, [&]{
        std::vector<uint64_t> expiredLevIds;
        uint64_t numEphemeral = 0;
        uint64_t numExpired = 0;
        uint64_t now = hoytech::curr_time_s();

        auto ramExpired = ephemeralStore.expire(now, cfg().events__ephemeralEventsLifetimeSeconds);
        auto ramEvicted = ephemeralStore.enforceLimits(
            cfg().events__ephemeralEventsMaxCount,
            cfg().events__ephemeralEventsMaxBytes
        );
        if (ramExpired || ramEvicted) {
            LI << "RAM ephemeral maintenance: expired=" << ramExpired << " evicted=" << ramEvicted
               << " resident=" << ephemeralStore.size() << " bytes=" << ephemeralStore.bytes();
        }

        {
            auto txn = env.txn_ro();

            auto mostRecent = getMostRecentLevId(txn);
            const uint64_t ephemeralLifetime = cfg().events__ephemeralEventsLifetimeSeconds;
            const bool ephemeralExpiryPossible = now >= ephemeralLifetime;
            const uint64_t ephemeralCutoff = ephemeralExpiryPossible ? now - ephemeralLifetime : 0;

            env.generic_foreachFull(txn, env.dbi_Event__expiration, lmdb::to_sv<uint64_t>(0), lmdb::to_sv<uint64_t>(0), [&](auto k, auto v) {
                auto expiration = lmdb::from_sv<uint64_t>(k);
                auto levId =  lmdb::from_sv<uint64_t>(v);

                if (expiration > now) return false;
                if (levId == mostRecent) return true; // don't delete because it could cause levId re-use

                if (expiration == 1) { // Ephemeral event
                    auto view = env.lookup_Event(txn, levId);
                    if (!view) throw herr("missing event from index, corrupt DB?");
                    uint64_t created = PackedEventView(view->buf).created_at();

                    if (ephemeralExpiryPossible && created <= ephemeralCutoff) {
                        numEphemeral++;
                        expiredLevIds.emplace_back(levId);
                    }
                } else {
                    numExpired++;
                    expiredLevIds.emplace_back(levId);
                }

                return true;
            });
        }

        if (expiredLevIds.size() > 0) {
            auto txn = env.txn_rw();
            NegentropyFilterCache neFilterCache;

            uint64_t numDeleted = deleteEvents(txn, neFilterCache, expiredLevIds, cfg().relay__negentropy__enabled);

            txn.commit();

            if (numDeleted) LI << "Deleted " << numDeleted << " events (ephemeral=" << numEphemeral << " expired=" << numExpired << ")";
        }
    });



    // Wake negentropy threads so abandoned sessions are expired even when idle.
    cron.repeat(5 * 1'000'000UL, [&]{
        if (cfg().relay__negentropy__enabled) {
            tpNegentropy.dispatchToAll([]{ return MsgNegentropy{MsgNegentropy::Expire{}}; });
        }
    });

    cron.run();

    while (1) std::this_thread::sleep_for(std::chrono::seconds(1'000'000));
}
