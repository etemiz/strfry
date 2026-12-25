#include "RelayServer.h"
#include "FairKey.h"
#include "FairKeyQueue.h"
#include "jsonParseUtils.h"
#include <chrono>
#include <cstring>
#include <limits>
#include <mutex>
#include <optional>
#include <string_view>
#include <unordered_map>

template <typename Consumer>
using BoundedNesting = tao::json::events::limit_nesting_depth<Consumer, 64>;

static std::string_view trimRelayUrl(std::string_view v) {
    while (!v.empty() && v.back() == '/') v.remove_suffix(1);
    return v;
}

// tao::json::from_string recurses once per nesting level and has no depth limit,
// so deeply nested untrusted JSON can overflow the ingester thread stack.
static bool hasExcessiveJsonDepth(std::string_view s, int maxDepth = 32) {
    int depth = 0;
    bool inString = false;
    for (size_t i = 0; i < s.size(); i++) {
        const char c = s[i];
        if (inString) {
            if (c == '\\') i++;
            else if (c == '"') inString = false;
        } else if (c == '"') {
            inString = true;
        } else if (c == '[' || c == '{') {
            if (++depth > maxDepth) return true;
        } else if (c == ']' || c == '}') {
            if (depth > 0) depth--;
        }
    }
    return false;
}

// REQ flood protection - per-IP and global rate limiting for REQ/COUNT.
// Config-gated: relay__maxReqPerIPPerDecaSec / relay__maxReqPerDecaSecGlobal (0 = disabled).
// Per-IP caps distributed REQ churn; global cap sheds load during reconnect storms.
namespace reqflood {
    struct Window {
        uint64_t windowStart = 0; // 10-second window index
        uint64_t count = 0;
    };

    static std::mutex mtx;
    static std::unordered_map<std::string, Window> perIP;
    static Window global;
}

// NEG flood protection. NEG-OPEN can scan the DB and build an in-memory sync
// vector, so it gets its own lower bucket instead of sharing REQ/COUNT.
// NEG-CLOSE is not counted. Config-gated: relay__maxNegPerIPPerDecaSec /
// relay__maxNegPerDecaSecGlobal (0 = disabled).
namespace negflood {
    struct Window {
        uint64_t windowStart = 0;
        uint64_t count = 0;
    };

    static std::mutex mtx;
    static std::unordered_map<std::string, Window> perIP;
    static Window global;
}

// EVENT flood protection. Per-IP limits run before JSON parsing; the global
// limit runs only after signature verification so invalid traffic cannot
// consume the shared writer budget. Config-gated:
// relay__maxEventPerIPPerDecaSec / relay__maxEventPerDecaSecGlobal (0 = off).
namespace eventflood {
    struct Window {
        uint64_t windowStart = 0;
        uint64_t count = 0;
    };

    static std::mutex mtx;
    static std::unordered_map<std::string, Window> perIP;
    static Window perIPWindow;
    static Window verifiedGlobal;

    static std::string idOf(const tao::json::value &v) {
        try {
            if (v.is_object()) {
                const auto &o = v.get_object();
                auto it = o.find("id");
                if (it != o.end() && it->second.is_string()) return it->second.get_string();
            }
        } catch (...) {}
        return "?";
    }

    // Local-only sources (health-check probes connect straight to 127.0.0.1)
    // must never be shed by the global window, or the probe would fail even
    // when the writer is healthy. Reverse proxies supply real client IPs, so
    // remote clients are never loopback here.
    static bool isLoopbackIP(const std::string &ip) {
        if (ip.size() == 4) return (unsigned char)ip[0] == 127;
        if (ip.size() == 16) {
            bool zeroPrefix = true;
            for (int i = 0; i < 15; i++) if (ip[i] != 0) { zeroPrefix = false; break; }
            if (zeroPrefix && ip[15] == 1) return true; // ::1
            // v4-mapped ::ffff:a.b.c.d (uWS often reports loopback this way)
            static const unsigned char pre[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
            if (memcmp(ip.data(), pre, 12) == 0 && (unsigned char)ip[12] == 127) return true;
        }
        return false;
    }

    // Count only events that passed signature verification and were queued for
    // the writer. Invalid pre-signature traffic must not consume this budget.
    static bool allowVerifiedGlobal(uint64_t cost = 1) {
        const bool glCap = cfg().relay__maxEventPerDecaSecGlobal > 0;
        if (!glCap) return true;
        const uint64_t win = hoytech::curr_time_us() / 10'000'000;
        std::lock_guard<std::mutex> lock(mtx);
        if (verifiedGlobal.windowStart != win) {
            verifiedGlobal.windowStart = win;
            verifiedGlobal.count = 0;
        }
        verifiedGlobal.count += cost;
        return verifiedGlobal.count <= (uint64_t)cfg().relay__maxEventPerDecaSecGlobal;
    }
}


void RelayServer::runIngester(ThreadPool<MsgIngester>::Thread &thr) {
    RelayServerCtx rsctx;

    struct ReqRateCheck {
        bool allowed = true;
        bool highWot = false;
        bool global = false;
        uint64_t count = 0;
        std::string pkHex;
    };

    auto checkReqRate = [&](uint64_t connId, const std::string &ipAddr) -> ReqRateCheck {
        ReqRateCheck check;

        std::string reqKey = ipAddr;
        uint64_t reqLimit = (uint64_t)cfg().relay__maxReqPerIPPerDecaSec;
        auto authIt = rsctx.connIdToAuthStatus.find(connId);
        if (authIt != rsctx.connIdToAuthStatus.end() &&
            authIt->second.highWot &&
            cfg().relay__maxReqPerHighWotPerDecaSec > 0) {
            reqKey = authIt->second.pubkKey;
            check.highWot = true;
            check.pkHex = authIt->second.pubkHex;
            reqLimit = (uint64_t)cfg().relay__maxReqPerHighWotPerDecaSec;
        }

        const uint64_t win = hoytech::curr_time_us() / 10'000'000; // 10s window index
        std::lock_guard<std::mutex> lock(reqflood::mtx);

        if (reqflood::global.windowStart != win) {
            // prune per-IP windows unused for >60s, once per window rotation
            for (auto it = reqflood::perIP.begin(); it != reqflood::perIP.end(); ) {
                if (win - it->second.windowStart > 6) it = reqflood::perIP.erase(it);
                else ++it;
            }
            reqflood::global.windowStart = win;
            reqflood::global.count = 0;
        }

        auto &w = reqflood::perIP[reqKey];
        if (w.windowStart != win) { w.windowStart = win; w.count = 0; }
        w.count++;

        if (reqLimit > 0 && w.count > reqLimit) {
            check.allowed = false;
            check.count = w.count;
            return check;
        }

        reqflood::global.count++;
        if (cfg().relay__maxReqPerDecaSecGlobal > 0 && reqflood::global.count > cfg().relay__maxReqPerDecaSecGlobal) {
            check.allowed = false;
            check.global = true;
            check.count = reqflood::global.count;
        }

        return check;
    };

    auto checkNegRate = [&](uint64_t connId, const std::string &ipAddr) -> ReqRateCheck {
        ReqRateCheck check;

        std::string negKey = ipAddr;
        uint64_t negLimit = (uint64_t)cfg().relay__maxNegPerIPPerDecaSec;
        auto authIt = rsctx.connIdToAuthStatus.find(connId);
        if (authIt != rsctx.connIdToAuthStatus.end() &&
            authIt->second.highWot &&
            cfg().relay__maxNegPerHighWotPerDecaSec > 0) {
            negKey = authIt->second.pubkKey;
            check.highWot = true;
            check.pkHex = authIt->second.pubkHex;
            negLimit = (uint64_t)cfg().relay__maxNegPerHighWotPerDecaSec;
        }

        const uint64_t win = hoytech::curr_time_us() / 10'000'000;
        std::lock_guard<std::mutex> lock(negflood::mtx);

        if (negflood::global.windowStart != win) {
            for (auto it = negflood::perIP.begin(); it != negflood::perIP.end(); ) {
                if (win - it->second.windowStart > 6) it = negflood::perIP.erase(it);
                else ++it;
            }
            negflood::global.windowStart = win;
            negflood::global.count = 0;
        }

        auto &w = negflood::perIP[negKey];
        if (w.windowStart != win) { w.windowStart = win; w.count = 0; }
        w.count++;

        if (negLimit > 0 && w.count > negLimit) {
            check.allowed = false;
            check.count = w.count;
            return check;
        }

        negflood::global.count++;
        if (cfg().relay__maxNegPerDecaSecGlobal > 0 && negflood::global.count > cfg().relay__maxNegPerDecaSecGlobal) {
            check.allowed = false;
            check.global = true;
            check.count = negflood::global.count;
        }

        return check;
    };

    auto identityFor = [&](uint64_t connId, const std::string &ipAddr) {
        bool highWot = false;
        auto authIt = rsctx.connIdToAuthStatus.find(connId);
        if (authIt != rsctx.connIdToAuthStatus.end() && authIt->second.highWot) highWot = true;
        return fairIdentityFor(ipAddr, highWot);
    };

    auto rejectReq = [&](uint64_t connId, const std::string &subIdStr, std::string error, std::string fairKey, uint8_t fairPriority) {
        std::optional<SubId> subId;
        try {
            subId.emplace(subIdStr);
        } catch (std::exception &) {
            // An invalid ID cannot match an existing subscription.
            sendClosedError(connId, subIdStr, std::move(error));
            return;
        }
        tpReqWorker.dispatch(connId, MsgReqWorker{MsgReqWorker::RemoveSub{connId, *subId, std::move(error), std::move(fairKey), fairPriority}});
    };

    FairKeyQueue<MsgIngester> fairQueue;
    std::vector<MsgWriter> writerMsgs;

    // Dispatch accepted events to the writer incrementally. A huge flood batch
    // can take tens of seconds to parse; dispatching only after the whole batch
    // starves the writer and makes fresh client EVENTs wait behind it.
    auto lastWriterDispatch = std::chrono::steady_clock::now();
    auto flushWriterMsgs = [&]() {
        if (writerMsgs.empty()) return;
        tpWriter.dispatchMulti(0, writerMsgs);
        writerMsgs.clear();
        lastWriterDispatch = std::chrono::steady_clock::now();
    };

    constexpr size_t kIngesterBatchSize = 64;

    while(1) {
        {
            auto drained = fairQueue.empty() ? thr.inbox.pop_all() : thr.inbox.pop_all_no_wait();
            for (auto &m : drained) {
                std::string key;
                uint8_t priority = 1;
                uint64_t connId = 0;
                if (auto *c = std::get_if<MsgIngester::ClientMessage>(&m.msg)) {
                    connId = c->connId;
                    key = c->fairKey;
                    priority = c->fairPriority;
                    if (key.empty()) key = c->ipAddr.empty() ? "unknown" : c->ipAddr;
                } else if (auto *n = std::get_if<MsgIngester::NewConn>(&m.msg)) {
                    connId = n->connId;
                    key = n->fairKey;
                    priority = n->fairPriority;
                } else if (auto *x = std::get_if<MsgIngester::CloseConn>(&m.msg)) {
                    connId = x->connId;
                    key = x->fairKey;
                    priority = x->fairPriority;
                }
                if (key.empty()) key = "conn:" + std::to_string(connId);
                fairQueue.enqueue(std::move(m), std::move(key), priority);
            }
        }

        auto txn = env.txn_ro();

        std::vector<MsgIngester> newMsgs;
        newMsgs.reserve(kIngesterBatchSize);
        for (size_t i = 0; i < kIngesterBatchSize; ++i) {
            auto next = fairQueue.popNext();
            if (!next) break;
            newMsgs.push_back(std::move(*next));
        }

        if (newMsgs.empty()) {
            txn.abort();
            continue;
        }

        for (auto &newMsg : newMsgs) {
            if (auto msg = std::get_if<MsgIngester::ClientMessage>(&newMsg.msg)) {
                try {
                    if (msg->payload.starts_with('[')) {
                        if (hasExcessiveJsonDepth(msg->payload)) throw herr("message nested too deeply");
                        auto payload = tao::json::from_string<BoundedNesting>(msg->payload);

                        if (cfg().relay__logging__dumpInAll) LI << "[" << msg->connId << "] dumpInAll: " << msg->payload; 

                        auto &arr = jsonGetArray(payload, "message is not an array");
                        if (arr.size() < 2) throw herr("too few array elements");

                        auto &cmd = jsonGetString(arr[0], "first element not a command like REQ");

                        if (cmd == "EVENT") {
                            PROM_INC_CLIENT_MSG(cmd);
                            if (cfg().relay__logging__dumpInEvents) LI << "[" << msg->connId << "] dumpInEvent: " << msg->payload; 

                            // Per-IP shedding is safe before parsing and verification:
                            // it only protects this IP's ingester budget. The global
                            // budget is enforced after verification below, so invalid
                            // or unsigned garbage cannot starve legitimate writers.
                            {
                                uint64_t eventLimit = (uint64_t)cfg().relay__maxEventPerIPPerDecaSec;
                                std::string eventKey = msg->ipAddr;
                                auto authIt = rsctx.connIdToAuthStatus.find(msg->connId);
                                if (authIt != rsctx.connIdToAuthStatus.end() &&
                                    authIt->second.highWot &&
                                    cfg().relay__maxEventPerHighWotPerDecaSec > 0) {
                                    eventKey = authIt->second.pubkKey;
                                    eventLimit = (uint64_t)cfg().relay__maxEventPerHighWotPerDecaSec;
                                }
                                if (eventLimit > 0 && !eventflood::isLoopbackIP(msg->ipAddr)) {
                                    bool limited = false;
                                    const uint64_t win = hoytech::curr_time_us() / 10'000'000;
                                    {
                                        std::lock_guard<std::mutex> lock(eventflood::mtx);
                                        if (eventflood::perIPWindow.windowStart != win) {
                                            for (auto it = eventflood::perIP.begin(); it != eventflood::perIP.end(); ) {
                                                if (win - it->second.windowStart > 6) it = eventflood::perIP.erase(it);
                                                else ++it;
                                            }
                                            eventflood::perIPWindow.windowStart = win;
                                        }
                                        auto &w = eventflood::perIP[eventKey];
                                        if (w.windowStart != win) { w.windowStart = win; w.count = 0; }
                                        w.count++;
                                        if (w.count > eventLimit) limited = true;
                                    }
                                    if (limited) {
                                        sendOKResponse(msg->connId, eventflood::idOf(arr[1]), false, "rate-limited: too many events, slow down");
                                        continue;
                                    }
                                }
                            }

                            PrometheusMetrics::HistTimer timer(PrometheusMetrics::getInstance().ingesterEventSeconds);
                            const size_t writerMsgsBefore = writerMsgs.size();
                            try {
                                ingesterProcessEvent(txn, rsctx, msg->connId, msg->ipAddr, arr[1], writerMsgs);
                            } catch (std::exception &e) {
                                sendOKResponse(msg->connId, arr[1].is_object() && arr[1].at("id").is_string() ? arr[1].at("id").get_string() : "?",
                                               false, std::string("invalid: ") + e.what());
                                if (cfg().relay__logging__invalidEvents) LI << "Rejected invalid event: " << e.what();
                            }
                            if (writerMsgs.size() > writerMsgsBefore &&
                                !eventflood::isLoopbackIP(msg->ipAddr)) {
                                const auto &addMsg = std::get<MsgWriter::AddEvent>(writerMsgs.back().msg);
                                PackedEventView packed(addMsg.packedStr);
                                const uint64_t eventCost = (isReplaceableKind(packed.kind()) || isParamReplaceableKind(packed.kind())) ? 3 : 1;
                                if (!eventflood::allowVerifiedGlobal(eventCost)) {
                                    writerMsgs.pop_back();
                                    sendOKResponse(msg->connId, eventflood::idOf(arr[1]), false,
                                                   "rate-limited: server busy, retry later");
                                    flushWriterMsgs();
                                    continue;
                                }
                            }
                            if (writerMsgs.size() > writerMsgsBefore) {
                                auto &add = std::get<MsgWriter::AddEvent>(writerMsgs.back().msg);
                                add.connState = msg->connState;
                                // Account allocated event buffers, token key and an allowance for
                                // queue/map overhead; temporary parsing allocations are separate.
                                const size_t bytes = sizeof(MsgWriter) + 256 + add.ipAddr.capacity() +
                                    add.packedStr.capacity() + add.jsonStr.capacity() + 2 * add.fairKey.capacity();
                                auto admitted = writerAdmission.acquire(add.fairKey, add.fairPriority, bytes, add.reservation);
                                if (admitted != WriterAdmission::Result::Accepted) {
                                    writerMsgs.pop_back();
                                    sendOKResponse(msg->connId, eventflood::idOf(arr[1]), false,
                                        admitted == WriterAdmission::Result::KeyFull
                                            ? "rate-limited: too many events, slow down"
                                            : "rate-limited: server busy, retry later");
                                    flushWriterMsgs();
                                    continue;
                                }
                            }
                        } else if (cmd == "AUTH") {
                            PROM_INC_CLIENT_MSG(cmd);
                            if (cfg().relay__logging__dumpInAll) LI << "[" << msg->connId << "] dumpInAuth: " << msg->payload;

                            bool authLimited = false;
                            auto authIt = rsctx.connIdToAuthStatus.find(msg->connId);
                            if (authIt != rsctx.connIdToAuthStatus.end() &&
                                ++authIt->second.authAttempts > 20) {
                                authLimited = true;
                            }
                            if (authLimited) {
                                sendOKResponse(msg->connId, eventflood::idOf(arr[1]), false,
                                               "rate-limited: too many auth attempts");
                                continue;
                            }

                            try {
                                ingesterProcessAuth(rsctx, msg->connId, arr[1]);
                            } catch (std::exception &e) {
                                PrometheusMetrics::getInstance().authFail.fetch_add(1, std::memory_order_relaxed);
                                sendOKResponse(msg->connId, eventflood::idOf(arr[1]), false,
                                               std::string("auth failed: ") + e.what());
                            }
                        } else if (cmd == "REQ" || cmd == "COUNT") {
                            PROM_INC_CLIENT_MSG(cmd);
                            if (cfg().relay__logging__dumpInReqs) LI << "[" << msg->connId << "] dumpInReq: " << msg->payload;

                            std::string subIdStr;

                            try {
                                // Rate-limit REQ/COUNT/NEG (per-IP and global), config-gated
                                subIdStr = jsonGetString(arr[1], "subscription id was not a string");

                                auto rate = checkReqRate(msg->connId, msg->ipAddr);
                                if (!rate.allowed) {
                                    if (rate.global) {
                                        LI << "REQ global load-shed: ip=" << renderIP(msg->ipAddr) << " connId=" << msg->connId << " global=" << rate.count;
                                    } else {
                                        if (rate.highWot) {
                                            LI << "REQ per-pubkey rate-limit: pk=" << rate.pkHex << " connId=" << msg->connId << " count=" << rate.count;
                                        } else {
                                            LI << "REQ per-IP rate-limit: ip=" << renderIP(msg->ipAddr) << " connId=" << msg->connId << " count=" << rate.count;
                                        }
                                    }
                                    rejectReq(msg->connId, subIdStr, rate.global ? "rate-limited: server busy, retry later" : "rate-limited: too many requests, slow down", msg->fairKey, msg->fairPriority);
                                    continue;
                                }

                                {
                                    auto id = identityFor(msg->connId, msg->ipAddr);
                                    ingesterProcessReq(txn, rsctx, msg->connId, arr, cmd == "COUNT", subIdStr, std::move(id.key), id.priority);
                                }
                            } catch (std::exception &e) {
                                if (subIdStr.size()) {
                                    rejectReq(msg->connId, subIdStr, std::string("bad req: ") + e.what(), msg->fairKey, msg->fairPriority);
                                } else {
                                    sendNoticeError(msg->connId, std::string("bad req: ") + e.what());
                                }
                            }
                        } else if (cmd == "CLOSE") {
                            PROM_INC_CLIENT_MSG(cmd);
                            if (cfg().relay__logging__dumpInReqs) LI << "[" << msg->connId << "] dumpInReq: " << msg->payload; 

                            try {
                                auto id = identityFor(msg->connId, msg->ipAddr);
                                ingesterProcessClose(txn, msg->connId, arr, std::move(id.key), id.priority);
                            } catch (std::exception &e) {
                                sendNoticeError(msg->connId, std::string("bad close: ") + e.what());
                            }
                        } else if (cmd == "NEG-OPEN" || cmd == "NEG-MSG" || cmd == "NEG-CLOSE") {
                            PROM_INC_CLIENT_MSG(cmd);
                            const auto &subIdStr = jsonGetString(arr[1], "NEG subscription id was not a string");
                            const SubId subId(subIdStr);
                            auto rejectNeg = [&](std::string error) {
                                tpNegentropy.dispatch(msg->connId, MsgNegentropy{MsgNegentropy::NegClose{msg->connId, subId, std::move(error), msg->fairKey, msg->fairPriority}});
                            };

                            try {
                                if (!cfg().relay__negentropy__enabled) throw herr("negentropy disabled");
                                if (cmd != "NEG-CLOSE") {
                                    auto rate = checkNegRate(msg->connId, msg->ipAddr);
                                    if (!rate.allowed) {
                                        PrometheusMetrics::getInstance().negRateLimited.fetch_add(1, std::memory_order_relaxed);
                                        rejectNeg(rate.global ? "rate-limited: server busy, retry later" : "rate-limited: too many requests, slow down");
                                        if (rate.global) {
                                            LI << "NEG global load-shed: ip=" << renderIP(msg->ipAddr) << " connId=" << msg->connId << " global=" << rate.count;
                                        } else if (rate.highWot) {
                                            LI << "NEG per-pubkey rate-limit: pk=" << rate.pkHex << " connId=" << msg->connId << " count=" << rate.count;
                                        } else {
                                            LI << "NEG per-IP rate-limit: ip=" << renderIP(msg->ipAddr) << " connId=" << msg->connId << " count=" << rate.count;
                                        }
                                        continue;
                                    }
                                }

                                bool highWot = false;
                                auto authIt = rsctx.connIdToAuthStatus.find(msg->connId);
                                if (authIt != rsctx.connIdToAuthStatus.end() && authIt->second.highWot) highWot = true;
                                auto id = identityFor(msg->connId, msg->ipAddr);
                                ingesterProcessNegentropy(txn, msg->connId, arr, highWot, std::move(id.key), id.priority);
                            } catch (std::exception &e) {
                                rejectNeg(std::string("negentropy error: ") + e.what());
                            }
                        } else {
                            throw herr("unknown cmd");
                        }
                    } else if (msg->payload == "\n") {
                        // Do nothing.
                        // This is for when someone is just sending newlines on websocat for debugging purposes.
                    } else {
                        throw herr("unparseable message");
                    }
                } catch (std::exception &e) {
                    sendNoticeError(msg->connId, std::string("bad msg: ") + e.what());
                }
            } else if (auto msg = std::get_if<MsgIngester::NewConn>(&newMsg.msg)) {
                if (cfg().relay__auth__enabled && cfg().relay__auth__serviceUrl.size() > 0) {
                    auto challenge = rsctx.challengeGenerator.get();
                    auto inserted = rsctx.connIdToAuthStatus.emplace(msg->connId, challenge);
                    if (inserted.second) inserted.first->second.highWotState = msg->highWotState;
                    sendAuthChallenge(msg->connId, challenge);
                    PrometheusMetrics::getInstance().authChallenges.fetch_add(1, std::memory_order_relaxed);
                }
            } else if (auto msg = std::get_if<MsgIngester::CloseConn>(&newMsg.msg)) {
                auto connId = msg->connId;

                rsctx.connIdToAuthStatus.erase(connId);

                tpReqWorker.dispatch(connId, MsgReqWorker{MsgReqWorker::CloseConn{connId, msg->fairKey, msg->fairPriority}});
                tpNegentropy.dispatch(connId, MsgNegentropy{MsgNegentropy::CloseConn{connId, msg->fairKey, msg->fairPriority}});
            }

            if (writerMsgs.size() >= 200 || std::chrono::steady_clock::now() - lastWriterDispatch >= std::chrono::milliseconds(50)) {
                flushWriterMsgs();
            }
        }

        flushWriterMsgs();
        txn.abort();
    }
}

void RelayServer::ingesterProcessEvent(lmdb::txn &txn, RelayServerCtx &rsctx, uint64_t connId, std::string ipAddr, const tao::json::value &origJson, std::vector<MsgWriter> &output) {
    std::string packedStr, jsonStr;

    parseAndVerifyEvent(origJson, rsctx.secpCtx, true, true, packedStr, jsonStr);

    PackedEventView packed(packedStr);
    Bytes32 authedPubkey;
    
    // Track event kind metrics
    PROM_INC_EVENT_KIND(std::to_string(packed.kind()));

    {
        // discard reposts that embed protected events
        if (packed.kind() == 6 || packed.kind() == 16) {
            if (origJson.at("content").get_string().find("[\"-\"]") != std::string::npos) {
                auto idHex = to_hex(packed.id());
                LI << "Repost embedded a protected event, blocking: " << idHex;
                sendOKResponse(connId, idHex, false, "blocked: reposts can't embed protected events");
                return;
            }
        }

        bool foundProtected = false;

        packed.foreachTag([&](char tagName, std::string_view){
            if (tagName == '-') {
                foundProtected = true;
                return false;
            }
            return true;
        });

        if (foundProtected) {
            // NIP-70 protected events must be rejected unless published by an authenticated public key
            // that matches the event author, so we do all the AUTH flow here

            auto idHex = to_hex(packed.id());

            if (!cfg().relay__auth__enabled) {
                LI << "[" << connId << "] Protected event and auth disabled, rejecting: " << idHex;
                sendOKResponse(connId, idHex, false, "blocked: event marked as protected");
                return;
            }

            if (cfg().relay__auth__serviceUrl.empty()) {
                // If we don't have a serviceUrl, just fail
                LI << "[" << connId << "] Protected event and no serviceUrl configured, rejecting: " << idHex;
                sendOKResponse(connId, idHex, false, "blocked: event marked as protected");
                return;
            }

            auto it = rsctx.connIdToAuthStatus.find(connId);
            if (it == rsctx.connIdToAuthStatus.end()) {
                // we haven't sent an AUTH event for this, so first we generate a challenge for this connection
                auto challenge = rsctx.challengeGenerator.get();
                rsctx.connIdToAuthStatus.emplace(connId, challenge);

                LI << "[" << connId << "] Protected event, requesting AUTH: " << idHex;
                sendAuthChallenge(connId, challenge);
                sendOKResponse(connId, idHex, false, "auth-required: event marked as protected");
                return;
            }

            const auto &as = it->second;

            if (!as.isAuthed()) {
                // not authenticated
                LI << "[" << connId << "] Protected event, AUTH already requested: " << idHex;
                sendOKResponse(connId, idHex, false, "auth-required: event marked as protected");
                return;
            } else if (as.authed != packed.pubkey()) {
                // authenticated as someone else
                sendOKResponse(connId, idHex, false, "restricted: must be published by the author");
                return;
            }

            // otherwise we proceed to accept the event
            authedPubkey = as.authed;
        }
    }

    {
        auto existing = lookupEventById(txn, packed.id());
        const bool memoryDuplicate = isEphemeralKind(packed.kind()) && ephemeralStore.contains(packed.id());
        if (existing || memoryDuplicate) {
            auto hexId = to_hex(packed.id());
            LI << "[" << connId << "] Duplicate event, skipping: " << hexId;
            sendOKResponse(connId, hexId, true, "duplicate: have this event");
            return;
        }
    }

    std::string fairKey;
    uint8_t fairPriority = 1;
    if (eventflood::isLoopbackIP(ipAddr)) {
        fairKey = "local:" + ipAddr;
        fairPriority = 3;
    } else {
        auto authIt = rsctx.connIdToAuthStatus.find(connId);
        if (authIt != rsctx.connIdToAuthStatus.end() &&
            authIt->second.highWot &&
            !authIt->second.pubkKey.empty()) {
            fairKey = authIt->second.pubkKey;
            fairPriority = 2;
        } else {
            fairKey = ipAddr.empty() ? "unknown" : ipAddr;
        }
    }

    output.emplace_back(MsgWriter{MsgWriter::AddEvent{connId, std::move(ipAddr), std::move(packedStr), std::move(jsonStr), authedPubkey, std::move(fairKey), fairPriority}});
}

void RelayServer::ingesterProcessReq(lmdb::txn &txn, RelayServerCtx &rsctx, uint64_t connId, const tao::json::value &arr, bool countOnly, std::string &outSubIdStr, std::string fairKey, uint8_t fairPriority) {
    if (arr.get_array().size() < 2 + 1) throw herr("arr too small");
    outSubIdStr = jsonGetString(arr[1], "subscription id was not a string");
    if (arr.get_array().size() > 2 + cfg().relay__maxReqFilterSize) throw herr("arr too big");

    uint64_t maxFilterLimit;

    if (countOnly) {
        // + 1 so we can distinguish exact count versus limit exceeded
        maxFilterLimit = cfg().relay__maxFilterLimitCount + 1;
        if (maxFilterLimit == 1) throw herr("COUNT disabled");
    } else {
        maxFilterLimit = cfg().relay__maxFilterLimit;
    }

    NostrFilterGroup filterGroup(arr, maxFilterLimit);

    try {
        rsctx.filterValidator.validate(filterGroup);
    } catch (std::exception &e) {
        throw herr("filter validation failed: ", e.what());
    }

    Subscription sub(connId, outSubIdStr, std::move(filterGroup), countOnly);
    sub.fairKey = std::move(fairKey);
    sub.fairPriority = fairPriority;

    tpReqWorker.dispatch(connId, MsgReqWorker{MsgReqWorker::NewSub{std::move(sub)}});
}

void RelayServer::ingesterProcessClose(lmdb::txn &txn, uint64_t connId, const tao::json::value &arr, std::string fairKey, uint8_t fairPriority) {
    if (arr.get_array().size() != 2) throw herr("arr too small/big");

    tpReqWorker.dispatch(connId, MsgReqWorker{MsgReqWorker::RemoveSub{connId, SubId(jsonGetString(arr[1], "CLOSE subscription id was not a string")), {}, std::move(fairKey), fairPriority}});
}

void RelayServer::ingesterProcessAuth(RelayServerCtx &rsctx, uint64_t connId, const tao::json::value &eventJson) {
    if (cfg().relay__auth__serviceUrl.empty()) throw herr("relay needs serviceUrl to be configured before AUTH can work");

    std::string packedStr, jsonStr;
    parseAndVerifyEvent(eventJson, rsctx.secpCtx, true, false, packedStr, jsonStr);

    PackedEventView packed(packedStr);

    if (packed.kind() != 22242) throw herr("wrong event kind, expected 22242");

    // NIP-42 allows roughly a 10 minute window; the normal ephemeral limit
    // (60s) is too short for slow remote signers and small clock skew.
    {
        const uint64_t now = hoytech::curr_time_s();
        const uint64_t ts = packed.created_at();
        if ((ts > now && ts - now > 600) || (now > ts && now - ts > 600)) {
            throw herr("auth event created_at outside allowed window");
        }
    }

    auto it = rsctx.connIdToAuthStatus.find(connId);
    if (it == rsctx.connIdToAuthStatus.end()) throw herr("no auth status available for connection");

    auto &as = it->second;

    bool foundChallenge = false;
    bool foundCorrectRelayUrl = false;
    const auto expectedRelayUrl = trimRelayUrl(cfg().relay__auth__serviceUrl);

    for (const auto &tagj : eventJson.at("tags").get_array()) {
        const auto &tag = tagj.get_array();
        if (tag.size() < 2) continue;
        const auto name = tag[0].as<std::string_view>();
        const auto value = tag[1].as<std::string_view>();
        if (name == "relay" && trimRelayUrl(value) == expectedRelayUrl) {
            foundCorrectRelayUrl = true;
        } else if (name == "challenge" && value == as.challengeSv()) {
            foundChallenge = true;
        }
    }

    if (!foundChallenge) throw herr("challenge string mismatch");
    if (!foundCorrectRelayUrl) throw herr("incorrect or missing relay tag, expected: " + cfg().relay__auth__serviceUrl);

    if (as.isAuthed()) {
        if (as.authed != packed.pubkey()) throw herr("already authenticated as different pubkey");
        sendOKResponse(connId, to_hex(packed.id()), true, "already authenticated");
        return;
    }

    // set the connection as authenticated with this pubkey
    auto pubkHex = to_hex(packed.pubkey());
    float wotHigh = 0.01f;
    try {
        wotHigh = std::stof(cfg().relay__auth__wotHigh);
    } catch (...) {}
    const bool highWot = wotReader.isHigh(pubkHex, cfg().relay__auth__wotDbPath, wotHigh);

    if (highWot) {
        std::string pubkKey = "pk:" + pubkHex;
        uint64_t highWotLimit = (uint64_t)cfg().relay__maxConnsPerHighWot;
        if (highWotLimit == 0) highWotLimit = (uint64_t)cfg().relay__maxConnsPerIP;
        auto lim = connLimiter.moveToPubkey(connId, pubkKey, highWotLimit);
        if (!lim.allowed) {
            PrometheusMetrics::getInstance().connLimitHighWotRejects.fetch_add(1, std::memory_order_relaxed);
            LI << "[" << connId << "] Conn limit per-high-WoT-pubkey: pk=" << pubkHex << " count=" << lim.count;
            closeConn(connId, "too many connections for this pubkey");
            return;
        }
        as.highWot = true;
        as.pubkKey = std::move(pubkKey);
    } else {
        as.highWot = false;
        as.pubkKey.clear();
    }

    as.authed = packed.pubkey();
    as.pubkHex = pubkHex;
    if (as.highWot && as.highWotState) as.highWotState->setHighWotKey(as.pubkKey);
    PrometheusMetrics::getInstance().authSuccess.fetch_add(1, std::memory_order_relaxed);

    LI << "[" << connId << "] AUTHed as " << pubkHex << " highWot=" << (as.highWot ? 1 : 0);
    sendOKResponse(connId, to_hex(packed.id()), true, "successfully authenticated");
}

void RelayServer::ingesterProcessNegentropy(lmdb::txn &txn, uint64_t connId, const tao::json::value &arr, bool highWot, std::string fairKey, uint8_t fairPriority) {
    const auto &vals = arr.get_array();

    if (vals.size() < 2) throw herr("negentropy query missing elements");

    const auto &cmd = jsonGetString(vals[0], "negentropy command was not a string");
    const auto &subscriptionStr = jsonGetString(vals[1], "NEG subscription id was not a string");

    if (cmd == "NEG-OPEN") {
        if (vals.size() < 4) throw herr("negentropy query missing elements");

        const uint64_t defaultMaxSyncEvents = cfg().relay__negentropy__maxSyncEvents;
        const uint64_t lowWotMaxSyncEvents = cfg().relay__negentropy__maxSyncEventsLowWot;
        const uint64_t lowWotCap = (lowWotMaxSyncEvents > 0 && lowWotMaxSyncEvents < defaultMaxSyncEvents)
            ? lowWotMaxSyncEvents
            : defaultMaxSyncEvents;
        const uint64_t maxSyncEvents = highWot ? defaultMaxSyncEvents : lowWotCap;
        const uint64_t maxFilterLimit = (maxSyncEvents == std::numeric_limits<uint64_t>::max())
            ? maxSyncEvents
            : maxSyncEvents + 1;

        auto filterJson = vals[2];
        if (!filterJson.is_object()) throw herr("negentropy filter must be an object");

        NostrFilterGroup filter = NostrFilterGroup::unwrapped(filterJson, maxFilterLimit);
        Subscription sub(connId, subscriptionStr, std::move(filter));
        sub.fairKey = fairKey;
        sub.fairPriority = fairPriority;

        filterJson.get_object().erase("since");
        filterJson.get_object().erase("until");
        std::string filterStr = tao::json::to_string(filterJson);

        std::string negPayload = from_hex(jsonGetString(vals[3], "negentropy payload not a string"));

        tpNegentropy.dispatch(connId, MsgNegentropy{MsgNegentropy::NegOpen{std::move(sub), std::move(filterStr), std::move(negPayload), highWot, maxSyncEvents, std::move(fairKey), fairPriority}});
    } else if (cmd == "NEG-MSG") {
        if (vals.size() < 3) throw herr("negentropy message missing elements");

        std::string negPayload = from_hex(jsonGetString(vals[2], "negentropy payload not a string"));
        tpNegentropy.dispatch(connId, MsgNegentropy{MsgNegentropy::NegMsg{connId, SubId(subscriptionStr), std::move(negPayload), std::move(fairKey), fairPriority}});
    } else if (cmd == "NEG-CLOSE") {
        tpNegentropy.dispatch(connId, MsgNegentropy{MsgNegentropy::NegClose{connId, SubId(subscriptionStr), {}, std::move(fairKey), fairPriority}});
    } else {
        throw herr("unknown command");
    }
}
