#include "RelayServer.h"

#include "FairKey.h"
#include "FairKeyQueue.h"
#include "StrfryTemplates.h"
#include "app_git_version.h"
#include "Favicon.h"
#include "Bech32Utils.h"

#include <array>
#include <mutex>
#include <unordered_map>
#include <cstring>
#include <deque>

// Maps live websocket pointers to their connection's queued-byte counter.
// Do not use WebSocket::getUserData() from send callbacks: uWS overwrites user
// data with a timer pointer when close() is called, before queued sends finish.
static flat_hash_map<uWS::WebSocket<uWS::SERVER>*, size_t*> g_wsQueuedBytes;

static void connSendAccountingCb(uWS::WebSocket<uWS::SERVER> *webSocket, void *data, bool cancelled, void *reserved) {
    if (!webSocket) return;
    auto it = g_wsQueuedBytes.find(webSocket);
    if (it == g_wsQueuedBytes.end()) return;
    size_t *queued = it->second;
    const size_t bytes = (size_t)(uintptr_t)data;
    if (*queued >= bytes) *queued -= bytes;
    else *queued = 0;
}

// Cheap raw EVENT ingress shedding for per-IP flood protection. A single IP
// sending huge EVENT frames is dropped before JSON parsing. The global budget
// is not enforced here: it is enforced after verification in the ingester.
// REQ/CLOSE/etc are untouched.
namespace wseventflood {
    struct Window { uint64_t windowStart = 0; uint64_t count = 0; };
    static std::mutex mtx;
    static std::unordered_map<std::string, Window> perIP;
    static Window perIPWindow;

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

    // returns true if this EVENT should be shed. High-WoT AUTHed connections
    // use their npub key as the bucket key (matching the ingester), when a
    // high-WoT cap is configured. Unauthed/low-WoT traffic stays IP-keyed.
    static bool shed(const std::string &ip, const std::string &bucketKey, bool highWot) {
        uint64_t limit = (uint64_t)cfg().relay__maxEventPerIPPerDecaSec;
        if (highWot && cfg().relay__maxEventPerHighWotPerDecaSec > 0) {
            limit = (uint64_t)cfg().relay__maxEventPerHighWotPerDecaSec;
        }
        if (limit == 0) return false;
        if (isLoopbackIP(ip)) return false; // local health checks
        const uint64_t win = hoytech::curr_time_us() / 10'000'000;
        std::lock_guard<std::mutex> lock(mtx);
        if (perIPWindow.windowStart != win) {
            for (auto it = perIP.begin(); it != perIP.end(); ) {
                if (win - it->second.windowStart > 6) it = perIP.erase(it);
                else ++it;
            }
            perIPWindow.windowStart = win;
        }
        auto &w = perIP[bucketKey];
        if (w.windowStart != win) { w.windowStart = win; w.count = 0; }
        w.count++;
        return w.count > limit;
    }
}

// AUTH flood shed at the websocket layer, before JSON parsing/signature checks.
// Runs only on the websocket thread, so no lock is needed.
namespace wsauthflood {
    struct Window { uint64_t windowStart = 0; uint64_t count = 0; };
    static std::unordered_map<std::string, Window> perIP;
    static Window perIPWindow;

    static bool shed(const std::string &ip) {
        constexpr uint64_t kMaxAuthPerIPPerDecaSec = 60;
        if (wseventflood::isLoopbackIP(ip)) return false;
        const uint64_t win = hoytech::curr_time_us() / 10'000'000;
        if (perIPWindow.windowStart != win) {
            for (auto it = perIP.begin(); it != perIP.end(); ) {
                if (win - it->second.windowStart > 6) it = perIP.erase(it);
                else ++it;
            }
            perIPWindow.windowStart = win;
        }
        auto &w = perIP[ip];
        if (w.windowStart != win) { w.windowStart = win; w.count = 0; }
        w.count++;
        return w.count > kMaxAuthPerIPPerDecaSec;
    }
}

static void skipJsonWhitespace(const char *m, size_t len, size_t &i) {
    while (i < len && (m[i] == ' ' || m[i] == '\t' || m[i] == '\r' || m[i] == '\n')) i++;
}

static bool looksLikeCommandMessage(const char *m, size_t len, const char *command) {
    size_t i = 0;
    skipJsonWhitespace(m, len, i);
    if (i >= len || m[i] != '[') return false;
    i++;
    skipJsonWhitespace(m, len, i);
    if (i >= len || m[i] != '"') return false;
    i++;
    const size_t commandLen = strlen(command);
    if (len - i < commandLen || memcmp(m + i, command, commandLen) != 0) return false;
    i += commandLen;
    if (i >= len || m[i] != '"') return false;
    i++;
    skipJsonWhitespace(m, len, i);
    return i < len && m[i] == ',';
}

static bool looksLikeEventMessage(const char *m, size_t len) {
    return looksLikeCommandMessage(m, len, "EVENT");
}

static bool looksLikeAuthMessage(const char *m, size_t len) {
    return looksLikeCommandMessage(m, len, "AUTH");
}

static bool looksLikeActiveClientMessage(const char *m, size_t len) {
    return looksLikeCommandMessage(m, len, "REQ") ||
           looksLikeCommandMessage(m, len, "COUNT") ||
           looksLikeEventMessage(m, len);
}



static std::string preGenerateHttpResponse(const std::string &contentType, const std::string &content, const std::string &extraHeaders = "") {
    std::string output = "HTTP/1.1 200 OK\r\n";
    output += std::string("Content-Type: ") + contentType + "\r\n";
    output += "Access-Control-Allow-Origin: *\r\n";
    output += "Connection: keep-alive\r\n";
    output += "Server: strfry\r\n";
    output += std::string("Content-Length: ") + std::to_string(content.size()) + "\r\n";
    output += extraHeaders;
    output += "\r\n";
    output += content;
    return output;
};



void RelayServer::runWebsocket(ThreadPool<MsgWebsocket>::Thread &thr) {
    struct Connection {
        uWS::WebSocket<uWS::SERVER> *websocket;
        uint64_t connId;
        uint64_t connectedTimestamp;
        std::string ipAddr;
        std::string fairKey;
        uint64_t lastShedNoticeUs = 0;
        bool sawNostrMsg = false;
        std::shared_ptr<ConnHighWotState> highWotState = std::make_shared<ConnHighWotState>();
        size_t socketQueuedBytes = 0;
        bool closing = false;
        struct Stats {
            uint64_t bytesUp = 0;
            uint64_t bytesUpCompressed = 0;
            uint64_t bytesDown = 0;
            uint64_t bytesDownCompressed = 0;
        } stats;

        Connection(uWS::WebSocket<uWS::SERVER> *p, uint64_t connId_)
            : websocket(p), connId(connId_), connectedTimestamp(hoytech::curr_time_us()) { }
        Connection(const Connection &) = delete;
        Connection(Connection &&) = delete;
    };

    uWS::Hub hub;
    uWS::Group<uWS::SERVER> *hubGroup = nullptr;
    flat_hash_map<uint64_t, Connection*> connIdToConnection;
    uint64_t nextConnectionId = 1;
    bool gracefulShutdown = false;
    uint64_t serverStart = ::time(nullptr);

    std::string tempBuf;
    tempBuf.reserve(cfg().events__maxEventSize + MAX_SUBID_SIZE + 100);

    constexpr size_t kMaxMsgsPerTick = 32;
    constexpr size_t kMaxFramesPerTick = 1024;
    constexpr size_t kMaxPendingMsgs = 100000;
    constexpr size_t kMaxPendingBytes = 256 * 1024 * 1024;
    constexpr size_t kMaxConnPendingBytes = 32 * 1024 * 1024;
    constexpr size_t kMaxConnPendingBytesHighWot = 128 * 1024 * 1024;
    constexpr size_t kMaxConnSocketQueuedBytes = 32 * 1024 * 1024;
    constexpr size_t kMaxConnSocketQueuedBytesHighWot = 128 * 1024 * 1024;
    constexpr size_t kMaxFanoutFramesPerTurn = 64;

    struct FanoutPayload {
        std::string evJson;
    };

    struct OutboxEntry {
        enum class Kind { Send, SendBinary, EventList, Fanout, Shutdown };
        struct SendData { std::string payload; };
        struct BinaryData { std::string payload; };
        struct EventListData {
            std::vector<std::string> payloads;
            bool compress = false;
        };
        struct FanoutData {
            std::shared_ptr<FanoutPayload> payload;
            std::vector<ConnIdSubId> recipients;
            size_t next = 0;
        };
        struct ShutdownData {};

        Kind kind = Kind::Send;
        uint64_t connId = 0;
        size_t bytes = 0;
        uint64_t order = 0;
        bool fanout = false;
        std::string fairKey;
        uint8_t fairPriority = 1;
        std::variant<SendData, BinaryData, EventListData, FanoutData, ShutdownData> data;
    };

    size_t pendingBytes = 0;
    flat_hash_map<uint64_t, size_t> pendingConnBytes;
    bool disconnectedPending = false;
    std::vector<std::pair<uint64_t, std::string>> connsToClose;
    uint64_t droppedFanoutSinceLog = 0;
    uint64_t lastDropLogUs = 0;
    uint64_t outboxOrder = 0;
    FairKeyQueue<OutboxEntry> outbox;

    auto accountEntryRemoved = [&](const OutboxEntry &entry) {
        if (pendingBytes >= entry.bytes) pendingBytes -= entry.bytes;
        else pendingBytes = 0;
        if (entry.connId) {
            auto it = pendingConnBytes.find(entry.connId);
            if (it != pendingConnBytes.end()) {
                if (it->second <= entry.bytes) pendingConnBytes.erase(it);
                else it->second -= entry.bytes;
            }
        }
    };

    auto priorityForConnection = [&](const Connection &c) -> uint8_t {
        return fairPriorityFor(c.ipAddr, c.highWotState->isHighWot());
    };

    // Batch ordinary disconnects into one sweep. Overflow evictions need
    // space immediately and can also reclaim any disconnected entries.
    auto sweepPending = [&]() {
        if (!disconnectedPending) return;
        outbox.removeWhere(
            [&](const OutboxEntry &entry) {
                return entry.connId && connIdToConnection.find(entry.connId) == connIdToConnection.end();
            },
            [&](const OutboxEntry &entry) {
                if (pendingBytes >= entry.bytes) pendingBytes -= entry.bytes;
                else pendingBytes = 0;
                if (entry.connId) {
                    auto it = pendingConnBytes.find(entry.connId);
                    if (it != pendingConnBytes.end()) {
                        if (it->second <= entry.bytes) pendingConnBytes.erase(it);
                        else it->second -= entry.bytes;
                    }
                }
            });
        disconnectedPending = false;
    };

    auto dropConnPending = [&](uint64_t connId) {
        outbox.removeWhere(
            [&](const OutboxEntry &entry) { return entry.connId == connId; },
            [&](const OutboxEntry &entry) {
                if (pendingBytes >= entry.bytes) pendingBytes -= entry.bytes;
                else pendingBytes = 0;
                if (entry.connId) {
                    auto it = pendingConnBytes.find(entry.connId);
                    if (it != pendingConnBytes.end()) {
                        if (it->second <= entry.bytes) pendingConnBytes.erase(it);
                        else it->second -= entry.bytes;
                    }
                }
            });
        pendingConnBytes.erase(connId);
    };

    auto scheduleConnClose = [&](uint64_t connId, std::string reason) {
        auto it = connIdToConnection.find(connId);
        if (it == connIdToConnection.end()) return;
        if (it->second->closing) return;
        it->second->closing = true;
        connsToClose.emplace_back(connId, std::move(reason));
    };

    auto flushConnCloses = [&]() {
        if (connsToClose.empty()) return;
        auto toClose = std::move(connsToClose);
        connsToClose.clear();
        for (auto &[connId, reason] : toClose) {
            auto it = connIdToConnection.find(connId);
            if (it == connIdToConnection.end()) continue;
            auto *c = it->second;
            LW << "[" << connId << "] Closing connection: " << reason;
            auto *ws = c->websocket;
            ws->close(1008, reason.c_str(), reason.size());
        }
    };

    auto dropOldestFanout = [&]() -> bool {
        const bool dropped = outbox.removeOldestWhere(
            [](const OutboxEntry &entry) { return entry.fanout; },
            [](const OutboxEntry &entry) { return entry.order; },
            [&](const OutboxEntry &entry) {
                if (pendingBytes >= entry.bytes) pendingBytes -= entry.bytes;
                else pendingBytes = 0;
            });
        if (dropped) droppedFanoutSinceLog++;
        return dropped;
    };

    auto evictLargestPendingConn = [&]() -> bool {
        uint64_t victim = 0;
        size_t victimBytes = 0;
        for (const auto &[connId, bytes] : pendingConnBytes) {
            if (bytes > victimBytes) { victim = connId; victimBytes = bytes; }
        }
        if (!victim) return false;
        dropConnPending(victim);
        scheduleConnClose(victim, "outbox overflow");
        return true;
    };

    auto enqueueFanout = [&](MsgWebsocket::SendEventToBatch &&batch) {
        // Split recipients by priority too, but enqueue every slice on its
        // original IP key so earlier replies and later events stay ordered.
        std::array<flat_hash_map<std::string, std::vector<ConnIdSubId>>, 4> groups;

        for (const auto &item : batch.list) {
            auto cit = connIdToConnection.find(item.connId);
            if (cit == connIdToConnection.end() || cit->second->closing) continue;
            const uint8_t priority = priorityForConnection(*cit->second);
            groups[priority][cit->second->fairKey].push_back(item);
        }

        const uint64_t payloadBytes = sizeof(FanoutPayload) + batch.evJson.capacity();
        size_t totalBytes = payloadBytes;
        size_t sliceCount = 0;
        for (const auto &byKey : groups) {
            sliceCount += byKey.size();
            for (const auto &[key, recipients] : byKey) {
                totalBytes += sizeof(OutboxEntry) + sizeof(OutboxEntry::FanoutData) +
                    recipients.capacity() * sizeof(ConnIdSubId) + key.capacity();
            }
        }
        if (sliceCount == 0) return;

        while (pendingBytes + totalBytes > kMaxPendingBytes || outbox.size() + sliceCount > kMaxPendingMsgs) {
            if (evictLargestPendingConn()) continue;
            if (dropOldestFanout()) continue;
            break;
        }
        if (pendingBytes + totalBytes > kMaxPendingBytes || outbox.size() + sliceCount > kMaxPendingMsgs) {
            droppedFanoutSinceLog++;
            return;
        }

        auto *rawPayload = new FanoutPayload{std::move(batch.evJson)};
        std::shared_ptr<FanoutPayload> payload(rawPayload, [&pendingBytes, payloadBytes](FanoutPayload *p) {
            if (pendingBytes >= payloadBytes) pendingBytes -= payloadBytes;
            else pendingBytes = 0;
            delete p;
        });
        pendingBytes += payloadBytes;

        for (uint8_t priority = 1; priority < groups.size(); ++priority) {
            for (auto &[key, recipients] : groups[priority]) {
                OutboxEntry entry;
                entry.kind = OutboxEntry::Kind::Fanout;
                entry.connId = 0;
                entry.fanout = true;
                entry.order = ++outboxOrder;
                entry.fairKey = key;
                entry.fairPriority = priority;
                OutboxEntry::FanoutData data;
                data.payload = payload;
                data.recipients = std::move(recipients);
                data.next = 0;
                entry.bytes = sizeof(OutboxEntry) + sizeof(OutboxEntry::FanoutData) +
                    data.recipients.capacity() * sizeof(ConnIdSubId) + entry.fairKey.capacity();
                entry.data = std::move(data);
                pendingBytes += entry.bytes;
                outbox.enqueue(std::move(entry), key, priority);
            }
        }
    };

    auto enqueueSingle = [&](MsgWebsocket &&msg) {
        if (auto *shutdown = std::get_if<MsgWebsocket::GracefulShutdown>(&msg.msg)) {
            (void)shutdown;
            OutboxEntry entry;
            entry.kind = OutboxEntry::Kind::Shutdown;
            entry.connId = 0;
            entry.fairKey = "global";
            entry.fairPriority = 3;
            entry.bytes = sizeof(OutboxEntry) + sizeof(OutboxEntry::ShutdownData) + entry.fairKey.capacity();
            entry.order = ++outboxOrder;
            entry.data = OutboxEntry::ShutdownData{};
            pendingBytes += entry.bytes;
            outbox.enqueue(std::move(entry), "global", 3);
            return;
        }

        uint64_t connId = 0;
        if (auto *m = std::get_if<MsgWebsocket::Send>(&msg.msg)) connId = m->connId;
        else if (auto *m = std::get_if<MsgWebsocket::SendBinary>(&msg.msg)) connId = m->connId;
        else if (auto *m = std::get_if<MsgWebsocket::SendEventList>(&msg.msg)) connId = m->connId;
        else return;

        auto cit = connIdToConnection.find(connId);
        if (cit == connIdToConnection.end() || cit->second->closing) return;
        auto *conn = cit->second;

        OutboxEntry entry;
        entry.connId = connId;
        entry.fairKey = conn->fairKey;
        entry.fairPriority = priorityForConnection(*conn);
        entry.order = ++outboxOrder;

        if (auto *m = std::get_if<MsgWebsocket::Send>(&msg.msg)) {
            entry.kind = OutboxEntry::Kind::Send;
            const size_t payloadSize = m->payload.size();
            entry.bytes = sizeof(OutboxEntry) + sizeof(OutboxEntry::SendData) + payloadSize + entry.fairKey.capacity();
            entry.data = OutboxEntry::SendData{std::move(m->payload)};
        } else if (auto *m = std::get_if<MsgWebsocket::SendBinary>(&msg.msg)) {
            entry.kind = OutboxEntry::Kind::SendBinary;
            const size_t payloadSize = m->payload.size();
            entry.bytes = sizeof(OutboxEntry) + sizeof(OutboxEntry::BinaryData) + payloadSize + entry.fairKey.capacity();
            entry.data = OutboxEntry::BinaryData{std::move(m->payload)};
        } else {
            auto *list = std::get_if<MsgWebsocket::SendEventList>(&msg.msg);
            entry.kind = OutboxEntry::Kind::EventList;
            size_t bytes = sizeof(OutboxEntry) + sizeof(OutboxEntry::EventListData) +
                list->payloads.size() * sizeof(std::string) + entry.fairKey.capacity();
            for (const auto &payload : list->payloads) bytes += payload.size();
            entry.bytes = bytes;
            entry.data = OutboxEntry::EventListData{std::move(list->payloads), list->compress};
        }

        const size_t perConnLimit = conn->highWotState->isHighWot()
            ? kMaxConnPendingBytesHighWot : kMaxConnPendingBytes;
        size_t curConnBytes = 0;
        auto pit = pendingConnBytes.find(connId);
        if (pit != pendingConnBytes.end()) curConnBytes = pit->second;
        if (curConnBytes + entry.bytes > perConnLimit) {
            dropConnPending(connId);
            scheduleConnClose(connId, "outbound queue limit exceeded");
            return;
        }

        while (pendingBytes + entry.bytes > kMaxPendingBytes || outbox.size() >= kMaxPendingMsgs) {
            if (evictLargestPendingConn()) continue;
            if (dropOldestFanout()) continue;
            break;
        }
        if (pendingBytes + entry.bytes > kMaxPendingBytes || outbox.size() >= kMaxPendingMsgs) {
            dropConnPending(connId);
            scheduleConnClose(connId, "outbox overflow");
            return;
        }

        cit = connIdToConnection.find(connId);
        if (cit == connIdToConnection.end() || cit->second->closing) return;

        pendingBytes += entry.bytes;
        pendingConnBytes[connId] += entry.bytes;
        const std::string key = entry.fairKey;
        const uint8_t priority = entry.fairPriority;
        outbox.enqueue(std::move(entry), key, priority);
    };

    auto supportedNips = []{
        tao::json::value output = tao::json::value::array({ 1, 2, 4, 9, 11, 28, 40, 70 });

        if (cfg().relay__auth__enabled && cfg().relay__auth__serviceUrl.size() > 0) output.push_back(42);
        if (cfg().relay__maxFilterLimitCount > 0) output.push_back(45);
        if (cfg().relay__negentropy__enabled) output.push_back(77);

        std::sort(output.get_array().begin(), output.get_array().end());

        if (cfg().relay__info__nips.size() == 0) return output;

        try {
            auto parsed = tao::json::from_string(cfg().relay__info__nips);
            if (!parsed.is_array()) throw herr("not an array");
            output = parsed;
        } catch (std::exception &e) {
            LE << "Unable to parse config param relay.info.nips, using default: " << e.what();
        }

        return output;
    };

    auto getServerInfoHttpResponse = [&supportedNips, ver = uint64_t(0), rendered = std::string("")]() mutable {
        if (ver != cfg().version()) {
            auto maybeNpub = [](std::string_view sv){
                if (sv.starts_with("npub1")) {
                    return to_hex(decodeBech32Simple(sv));
                } else {
                    return std::string(sv);
                }
            };

            tao::json::value nip11 = tao::json::value({
                { "supported_nips", supportedNips() },
                { "software", "git+https://github.com/hoytech/strfry.git" },
                { "version", APP_GIT_VERSION },
                { "negentropy", negentropy::PROTOCOL_VERSION - 0x60 },
                { "limitation", tao::json::value({
                    { "max_message_length", cfg().relay__maxWebsocketPayloadSize },
                    { "max_subscriptions", cfg().relay__maxSubsPerConnection },
                    { "max_limit", cfg().relay__maxFilterLimit },
                }) },
            });

            if (cfg().relay__info__name.size()) nip11["name"] = cfg().relay__info__name;
            if (cfg().relay__info__description.size()) nip11["description"] = cfg().relay__info__description;
            if (cfg().relay__info__contact.size()) nip11["contact"] = cfg().relay__info__contact;
            if (cfg().relay__info__pubkey.size()) nip11["pubkey"] = maybeNpub(cfg().relay__info__pubkey);
            if (cfg().relay__info__icon.size()) nip11["icon"] = cfg().relay__info__icon;
            if (cfg().relay__info__banner.size()) nip11["banner"] = cfg().relay__info__banner;
            if (cfg().relay__info__self.size()) nip11["self"] = maybeNpub(cfg().relay__info__self);
            if (cfg().relay__info__privacy.size()) nip11["privacy_policy"] = cfg().relay__info__privacy;
            if (cfg().relay__info__terms.size()) nip11["terms_of_service"] = cfg().relay__info__terms;

            rendered = preGenerateHttpResponse("application/json", tao::json::to_string(nip11));
            ver = cfg().version();
        }

        return std::string_view(rendered); // memory only valid until next call
    };

    auto getLandingPageHttpResponse = [&supportedNips, &serverStart, ver = uint64_t(0), lastUpdate = uint64_t(0), rendered = std::string("")]() mutable {
        if (ver != cfg().version() || (uint64_t)::time(nullptr) - lastUpdate > 3600) {
            auto maybeUrl = [](std::string_view inp){
                if (inp.starts_with("http://") || inp.starts_with("https://")) {
                    std::string output = "<a href=\"";
                    output += templarInternal::htmlEscape(inp, true);
                    output += "\">";
                    output += templarInternal::htmlEscape(inp, false);
                    output += "</a>";
                    return output;
                }
                return templarInternal::htmlEscape(inp, false);
            };

            auto maybeNpub = [](std::string_view inp){
                try {
                    if (inp.size() != 64) throw herr("invalid length for pubkey");
                    return encodeBech32Simple("npub", hoytech::from_hex(inp));
                } catch(...) {
                }

                return std::string(inp);
            };

            struct {
                std::string supportedNips;
                std::string version;
                uint64_t negentropy;
                std::function<std::string(std::string_view)> maybeUrl;
                std::function<std::string(std::string_view)> maybeNpub;
                uint64_t uptime;
            } ctx = { tao::json::to_string(supportedNips()), APP_GIT_VERSION, negentropy::PROTOCOL_VERSION - 0x60, maybeUrl, maybeNpub, (uint64_t)::time(nullptr) - serverStart };

            rendered = preGenerateHttpResponse("text/html", ::strfrytmpl::landing(ctx).str);
            ver = cfg().version();
            lastUpdate = ::time(nullptr);
        }

        return std::string_view(rendered); // memory only valid until next call
    };

    auto getNodeInfoHttpResponse = [ver = uint64_t(0), rendered = std::string("")](std::string host) mutable {
        if (ver != cfg().version()) {
            tao::json::value nodeinfo = tao::json::value({
                { "links", tao::json::value::array({
                    tao::json::value({
                        { "rel", "http://nodeinfo.diaspora.software/ns/schema/2.1" },
                        { "href", "https://" + host + "/nodeinfo/2.1" },
                    }),
                }) },
            });

            rendered = preGenerateHttpResponse("application/json", tao::json::to_string(nodeinfo));
            ver = cfg().version();
        }

        return std::string_view(rendered); // memory only valid until next call
    };

    auto getNodeInfo21HttpResponse = [ver = uint64_t(0), rendered = std::string("")]() mutable {
        if (ver != cfg().version()) {
            // https://github.com/jhass/nodeinfo/blob/main/schemas/2.1/schema.json
            tao::json::value nodeinfo = tao::json::value({
                { "version", "2.1" },
                { "software", tao::json::value({
                    { "name", "strfry" },
                    { "version", APP_GIT_VERSION },
                    { "repository", "https://github.com/hoytech/strfry"},
                    { "homepage", "https://github.com/hoytech/strfry"},
                }) },
                { "protocols", tao::json::value::array({
                    "nostr",
                }) },
                { "services", tao::json::value({
                    { "inbound", tao::json::value::array({}) },
                    { "outbound", tao::json::value::array({}) },
                }) },
                { "openRegistrations", false },
                { "usage", tao::json::value({
                    { "users", tao::json::value({}) },
                }) },
                { "metadata", tao::json::value({
                    { "features", tao::json::value::array({
                        "nostr_relay",
                    }) },
                }) },
            });

            rendered = preGenerateHttpResponse("application/json", tao::json::to_string(nodeinfo));
            ver = cfg().version();
        }

        return std::string_view(rendered); // memory only valid until next call
    };

    std::string faviconResponse = preGenerateHttpResponse("image/x-icon", favicon(), "Cache-Control: public, max-age=31536000\r\n");


    {
        int extensionOptions = 0;

        if (cfg().relay__compression__enabled) extensionOptions |= uWS::PERMESSAGE_DEFLATE;
        if (cfg().relay__compression__slidingWindow) extensionOptions |= uWS::SLIDING_DEFLATE_WINDOW;

        hubGroup = hub.createGroup<uWS::SERVER>(extensionOptions, cfg().relay__maxWebsocketPayloadSize);
    }

    if (cfg().relay__autoPingSeconds) hubGroup->startAutoPing(cfg().relay__autoPingSeconds * 1'000);

    hubGroup->onHttpRequest([&](uWS::HttpResponse *res, uWS::HttpRequest req, char *data, size_t length, size_t remainingBytes){
        LI << "HTTP request for [" << req.getUrl().toString() << "]";

        std::string host = req.getHeader("host").toString();
        std::string url = req.getUrl().toString();

        if (url == "/metrics") {
            auto metrics = PrometheusMetrics::getInstance().render();
            auto response = preGenerateHttpResponse("text/plain; version=0.0.4", metrics);
            res->write(response.data(), response.size());
        } else if (url == "/.well-known/nodeinfo") {
            auto nodeInfo = getNodeInfoHttpResponse(host);
            res->write(nodeInfo.data(), nodeInfo.size());
        } else if (url == "/nodeinfo/2.1") {
            auto nodeInfo = getNodeInfo21HttpResponse();
            res->write(nodeInfo.data(), nodeInfo.size());
        } else if (url == "/favicon.ico") {
            res->write(faviconResponse.data(), faviconResponse.size());
        } else if (req.getHeader("accept").toStringView() == "application/nostr+json") {
            auto info = getServerInfoHttpResponse();
            res->write(info.data(), info.size());
        } else {
            auto landing = getLandingPageHttpResponse();
            res->write(landing.data(), landing.size());
        }
    });

    hubGroup->onConnection([&](uWS::WebSocket<uWS::SERVER> *ws, uWS::HttpRequest req) {
        uint64_t connId = nextConnectionId++;

        Connection *c = new Connection(ws, connId);

        if (cfg().relay__realIpHeader.size()) {
            auto header = req.getHeader(cfg().relay__realIpHeader.c_str()).toString(); // not string_view: parseIP needs trailing 0 byte

            // HACK: uWebSockets strips leading : characters, which interferes with IPv6 parsing.
            // This fixes it for the common ::1 and ::ffff:1.2.3.4 cases. FIXME: fix the underlying library.
            if (header == "1" || header.starts_with("ffff:")) header = std::string("::") + header;

            c->ipAddr = parseIP(header);
            if (c->ipAddr.size() == 0) LW << "Couldn't parse IP from header " << cfg().relay__realIpHeader << ": " << header;
        }

        if (c->ipAddr.size() == 0) c->ipAddr = ws->getAddressBytes();
        c->fairKey = fairIsLoopbackIP(c->ipAddr) ? "local:" + c->ipAddr : (c->ipAddr.empty() ? "unknown" : c->ipAddr);

        ws->setUserData((void*)c);
        connIdToConnection.emplace(connId, c);
        g_wsQueuedBytes[ws] = &c->socketQueuedBytes;

        bool compEnabled, compSlidingWindow;
        ws->getCompressionState(compEnabled, compSlidingWindow);
        LI << "[" << connId << "] Connect from " << renderIP(c->ipAddr)
           << " compression=" << (compEnabled ? 'Y' : 'N')
           << " sliding=" << (compSlidingWindow ? 'Y' : 'N')
        ;

        if (!wseventflood::isLoopbackIP(c->ipAddr)) {
            PrometheusMetrics::getInstance().wsConnections.fetch_add(1, std::memory_order_relaxed);
        }

        {
            const uint64_t ipLimit = (uint64_t)cfg().relay__maxConnsPerIP;
            auto lim = connLimiter.add(connId, ConnLimiter::ipKey(c->ipAddr), ipLimit);
            if (!lim.allowed) {
                PrometheusMetrics::getInstance().connLimitIPRejects.fetch_add(1, std::memory_order_relaxed);
                LI << "[" << connId << "] Conn limit per-IP: ip=" << renderIP(c->ipAddr) << " count=" << lim.count;
                scheduleConnClose(connId, "too many connections from this IP");
                flushConnCloses();
                return;
            }
        }

        if (cfg().relay__auth__enabled && cfg().relay__auth__serviceUrl.size() > 0) {
            tpIngester.dispatch(connId, MsgIngester{MsgIngester::NewConn{connId, c->highWotState, c->fairKey, fairPriorityFor(c->ipAddr, false)}});
        }

        if (cfg().relay__enableTcpKeepalive) {
            int optval = 1;
            if (setsockopt(ws->getFd(), SOL_SOCKET, SO_KEEPALIVE, &optval, sizeof(optval))) {
                LW << "Failed to enable TCP keepalive: " << strerror(errno);
            }
        }
    });

    hubGroup->onDisconnection([&](uWS::WebSocket<uWS::SERVER> *ws, int code, char *message, size_t length) {
        auto *c = (Connection*)ws->getUserData();
        uint64_t connId = c->connId;
        connLimiter.remove(connId);

        auto upComp = renderPercent(1.0 - (double)c->stats.bytesUpCompressed / c->stats.bytesUp);
        auto downComp = renderPercent(1.0 - (double)c->stats.bytesDownCompressed / c->stats.bytesDown);

        LI << "[" << connId << "] Disconnect from " << renderIP(c->ipAddr)
           << " (" << code << "/" << (message ? std::string_view(message, length) : "-") << ")"
           << " UP: " << renderSize(c->stats.bytesUp) << " (" << upComp << " compressed)"
           << " DN: " << renderSize(c->stats.bytesDown) << " (" << downComp << " compressed)"
        ;

        c->highWotState->closed.store(true, std::memory_order_release);
        tpIngester.dispatch(connId, MsgIngester{MsgIngester::CloseConn{connId, c->fairKey, priorityForConnection(*c)}});

        if (pendingConnBytes.erase(connId)) disconnectedPending = true;
        connIdToConnection.erase(connId);
        g_wsQueuedBytes.erase(ws);
        delete c;

        if (gracefulShutdown) {
            LI << "Graceful shutdown in progress: " << connIdToConnection.size() << " connections remaining";
            if (connIdToConnection.size() == 0) {
                LW << "All connections closed, shutting down";
                ::exit(0);
            }
        }
    });

    hubGroup->onMessage2([&](uWS::WebSocket<uWS::SERVER> *ws, char *message, size_t length, uWS::OpCode opCode, size_t compressedSize) {
        auto &c = *(Connection*)ws->getUserData();
        if (c.closing) return;

        c.stats.bytesDown += length;
        c.stats.bytesDownCompressed += compressedSize;

        if (!c.sawNostrMsg && looksLikeActiveClientMessage(message, length)) {
            c.sawNostrMsg = true;
            if (!wseventflood::isLoopbackIP(c.ipAddr)) {
                PrometheusMetrics::getInstance().wsActiveConnections.fetch_add(1, std::memory_order_relaxed);
            }
        }

        if (looksLikeAuthMessage(message, length) && wsauthflood::shed(c.ipAddr)) {
            const uint64_t now = hoytech::curr_time_us();
            if (c.lastShedNoticeUs == 0 || now - c.lastShedNoticeUs >= 10'000'000) {
                c.lastShedNoticeUs = now;
                sendNoticeError(c.connId, "rate-limited: too many auth attempts, slow down");
            }
            return;
        }

        if (looksLikeEventMessage(message, length)) {
            const bool useHighWotBucket = c.highWotState->isHighWot() && cfg().relay__maxEventPerHighWotPerDecaSec > 0;
            std::string highWotKey;
            const std::string *bucketKey = &c.ipAddr;
            if (useHighWotBucket) {
                highWotKey.assign(c.highWotState->highWotKey());
                bucketKey = &highWotKey;
            }

            if (wseventflood::shed(c.ipAddr, *bucketKey, useHighWotBucket)) {
                const uint64_t now = hoytech::curr_time_us();
                if (c.lastShedNoticeUs == 0 || now - c.lastShedNoticeUs >= 10'000'000) {
                    c.lastShedNoticeUs = now;
                    sendNoticeError(c.connId, "rate-limited: too many events, slow down");
                }
                return;
            }
        }

        {
            tpIngester.dispatch(c.connId, MsgIngester{MsgIngester::ClientMessage{c.connId, c.ipAddr, std::string(message, length), c.highWotState, c.fairKey, priorityForConnection(c)}});
        }
    });


    std::function<void()> asyncCb = [&]{
        sweepPending();
        {
            auto newMsgs = thr.inbox.pop_all_no_wait();
            for (auto &newMsg : newMsgs) {
                if (auto *batch = std::get_if<MsgWebsocket::SendEventToBatch>(&newMsg.msg)) {
                    enqueueFanout(std::move(*batch));
                } else if (auto *cl = std::get_if<MsgWebsocket::Close>(&newMsg.msg)) {
                    scheduleConnClose(cl->connId, std::move(cl->reason));
                } else {
                    enqueueSingle(std::move(newMsg));
                }
            }
        }
        flushConnCloses();

        if (droppedFanoutSinceLog) {
            const uint64_t now = hoytech::curr_time_us();
            if (lastDropLogUs == 0 || now - lastDropLogUs >= 10'000'000) {
                LW << "Websocket outbox overflow: droppedFanout=" << droppedFanoutSinceLog
                   << " pendingMsgs=" << outbox.size()
                   << " pendingBytes=" << pendingBytes;
                droppedFanoutSinceLog = 0;
                lastDropLogUs = now;
            }
        }

        const bool compressFanoutEvents = cfg().relay__compression__fanoutEvents;

        auto doSend = [&](uint64_t connId, std::string_view payload, uWS::OpCode opCode, bool compress){
            auto it = connIdToConnection.find(connId);
            if (it == connIdToConnection.end()) return;
            auto &c = *it->second;
            if (c.closing) return;

            const size_t payloadSize = payload.size();
            c.socketQueuedBytes += payloadSize;
            size_t compressedSize = 0;
            c.websocket->send(payload.data(), payloadSize, opCode, connSendAccountingCb, (void*)(uintptr_t)payloadSize, compress, &compressedSize);
            c.stats.bytesUp += payloadSize;
            c.stats.bytesUpCompressed += compressedSize;

            const size_t socketLimit = c.highWotState->isHighWot()
                ? kMaxConnSocketQueuedBytesHighWot : kMaxConnSocketQueuedBytes;
            if (c.socketQueuedBytes > socketLimit) {
                scheduleConnClose(connId, "client too slow reading");
            }
        };

        size_t processedMsgs = 0;
        size_t processedFrames = 0;
        while (!outbox.empty() && processedMsgs < kMaxMsgsPerTick && processedFrames < kMaxFramesPerTick) {
            auto nextEntry = outbox.popNext();
            if (!nextEntry) break;
            OutboxEntry entry = std::move(*nextEntry);

            auto requeueFront = [&]() {
                std::string key = entry.fairKey;
                const uint8_t priority = entry.fairPriority;
                outbox.pushFront(std::move(entry), key, priority);
            };

            if (entry.kind == OutboxEntry::Kind::Fanout) {
                auto &d = std::get<OutboxEntry::FanoutData>(entry.data);
                const size_t remaining = d.recipients.size() - d.next;
                size_t budget = std::min(remaining, kMaxFanoutFramesPerTurn);
                budget = std::min(budget, kMaxFramesPerTick - processedFrames);
                if (budget == 0) {
                    requeueFront();
                    break;
                }

                tempBuf.reserve(13 + MAX_SUBID_SIZE + d.payload->evJson.size());
                tempBuf.resize(10 + MAX_SUBID_SIZE);
                tempBuf += "\",";
                tempBuf += d.payload->evJson;
                tempBuf += "]";

                size_t sent = 0;
                for (size_t i = 0; i < budget && d.next < d.recipients.size(); ++i) {
                    auto &item = d.recipients[d.next];
                    auto subIdSv = item.subId.sv();
                    auto *ptr = tempBuf.data() + MAX_SUBID_SIZE - subIdSv.size();
                    memcpy(ptr, "[\"EVENT\",\"", 10);
                    memcpy(ptr + 10, subIdSv.data(), subIdSv.size());
                    doSend(item.connId, std::string_view(ptr, 13 + subIdSv.size() + d.payload->evJson.size()), uWS::OpCode::TEXT, compressFanoutEvents);
                    d.next++;
                    processedFrames++;
                    sent++;
                }
                if (sent) PrometheusMetrics::getInstance().nostrRelayMessages.inc("EVENT", sent);

                if (d.next < d.recipients.size()) {
                    requeueFront();
                } else {
                    accountEntryRemoved(entry);
                    processedMsgs++;
                }
            } else if (entry.kind == OutboxEntry::Kind::Send) {
                auto &d = std::get<OutboxEntry::SendData>(entry.data);
                doSend(entry.connId, d.payload, uWS::OpCode::TEXT, true);
                accountEntryRemoved(entry);
                processedMsgs++;
                processedFrames++;
            } else if (entry.kind == OutboxEntry::Kind::SendBinary) {
                auto &d = std::get<OutboxEntry::BinaryData>(entry.data);
                doSend(entry.connId, d.payload, uWS::OpCode::BINARY, true);
                accountEntryRemoved(entry);
                processedMsgs++;
                processedFrames++;
            } else if (entry.kind == OutboxEntry::Kind::EventList) {
                auto &d = std::get<OutboxEntry::EventListData>(entry.data);
                const size_t frameCount = d.payloads.size();
                if (processedFrames > 0 && processedFrames + frameCount > kMaxFramesPerTick) {
                    requeueFront();
                    break;
                }

                if (frameCount) {
                    PrometheusMetrics::getInstance().nostrRelayMessages.inc("EVENT", frameCount);

                    auto it = connIdToConnection.find(entry.connId);
                    if (it != connIdToConnection.end() && !it->second->closing) {
                        auto &c = *it->second;

                        if (d.compress) {
                            for (const auto &payload : d.payloads) {
                                if (c.closing) break;
                                doSend(entry.connId, payload, uWS::OpCode::TEXT, true);
                            }
                        } else {
                            size_t totalBytes = 0;
                            for (const auto &payload : d.payloads) totalBytes += payload.size();

                            c.socketQueuedBytes += totalBytes;
                            std::vector<int> excluded;
                            auto *prepared = uWS::WebSocket<uWS::SERVER>::prepareMessageBatch(
                                d.payloads, excluded, uWS::OpCode::TEXT, false, connSendAccountingCb);
                            c.websocket->sendPrepared(prepared, (void*)(uintptr_t)totalBytes);
                            uWS::WebSocket<uWS::SERVER>::finalizeMessage(prepared);

                            c.stats.bytesUp += totalBytes;
                            c.stats.bytesUpCompressed += totalBytes;

                            const size_t socketLimit = c.highWotState->isHighWot()
                                ? kMaxConnSocketQueuedBytesHighWot : kMaxConnSocketQueuedBytes;
                            if (c.socketQueuedBytes > socketLimit) {
                                scheduleConnClose(entry.connId, "client too slow reading");
                            }
                        }
                    }
                }

                accountEntryRemoved(entry);
                processedMsgs++;
                processedFrames += frameCount;
            } else if (entry.kind == OutboxEntry::Kind::Shutdown) {
                LW << "Initiating graceful shutdown: " << connIdToConnection.size() << " connections remaining";
                gracefulShutdown = true;
                hubGroup->stopListening();
                accountEntryRemoved(entry);
                processedMsgs++;
                processedFrames++;
            }
        }

        flushConnCloses();

        if (!outbox.empty()) {
            hubTrigger->send();
        }
    };

    hubTrigger = new uS::Async(hub.getLoop());
    hubTrigger->setData(&asyncCb);

    hubTrigger->start([](uS::Async *a){
        auto *r = static_cast<std::function<void()> *>(a->getData());
        (*r)();
    });



    int port = cfg().relay__port;

    std::string bindHost = cfg().relay__bind;

    if (!hub.listen(bindHost.c_str(), port, nullptr, uS::REUSE_PORT, hubGroup)) throw herr("unable to listen on port ", port);

    LI << "Started websocket server on " << bindHost << ":" << port;

    hub.run();
}
