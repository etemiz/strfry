#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <sstream>
#include <map>
#include <mutex>
#include <shared_mutex>

// Simple thread-safe Prometheus metrics implementation
// Supports counters with labels

class PrometheusMetrics {
public:
    // Counter for tracking cumulative values
    class Counter {
    private:
        std::atomic<uint64_t> value{0};
        
    public:
        void inc(uint64_t n = 1) {
            value.fetch_add(n, std::memory_order_relaxed);
        }
        
        uint64_t get() const {
            return value.load(std::memory_order_relaxed);
        }
    };

    // Labeled counter - allows multiple counters with different label values
    class LabeledCounter {
    private:
        mutable std::shared_mutex mutex;
        std::map<std::string, Counter> counters;
        
    public:
        void inc(const std::string& label, uint64_t n = 1) {
            // Try read lock first for common case
            {
                std::shared_lock<std::shared_mutex> lock(mutex);
                auto it = counters.find(label);
                if (it != counters.end()) {
                    it->second.inc(n);
                    return;
                }
            }
            
            // Need to create new counter
            std::unique_lock<std::shared_mutex> lock(mutex);
            counters[label].inc(n);
        }
        
        std::map<std::string, uint64_t> getAll() const {
            std::shared_lock<std::shared_mutex> lock(mutex);
            std::map<std::string, uint64_t> result;
            for (const auto& [label, counter] : counters) {
                result[label] = counter.get();
            }
            return result;
        }
    };


    // Fixed-bucket latency histogram (seconds). Thread-safe; buckets are
    // cumulative at render time. Used for writer/plugin/ingester timing.
    class Histogram {
    public:
        static constexpr std::size_t kBuckets = 8;
        static constexpr double bounds[kBuckets] = {0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0};

        Histogram() {
            for (auto &b : bucketCounts) b.store(0, std::memory_order_relaxed);
        }

        void observe(double seconds) {
            if (seconds < 0) seconds = 0;
            count.fetch_add(1, std::memory_order_relaxed);
            sumNs.fetch_add(static_cast<uint64_t>(seconds * 1e9), std::memory_order_relaxed);
            for (std::size_t i = 0; i < kBuckets; i++) {
                if (seconds <= bounds[i]) bucketCounts[i].fetch_add(1, std::memory_order_relaxed);
            }
        }

        void render(std::ostringstream &out, const std::string &name, const std::string &help) const {
            out << "# HELP " << name << " " << help << "\n";
            out << "# TYPE " << name << " histogram\n";
            for (std::size_t i = 0; i < kBuckets; i++) {
                out << name << "_bucket{le=\"" << bounds[i] << "\"} "
                    << bucketCounts[i].load(std::memory_order_relaxed) << "\n";
            }
            out << name << "_bucket{le=\"+Inf\"} " << count.load(std::memory_order_relaxed) << "\n";
            out << name << "_sum " << (sumNs.load(std::memory_order_relaxed) / 1e9) << "\n";
            out << name << "_count " << count.load(std::memory_order_relaxed) << "\n";
        }

    private:
        std::array<std::atomic<uint64_t>, kBuckets> bucketCounts;
        std::atomic<uint64_t> count{0};
        std::atomic<uint64_t> sumNs{0};
    };

    struct HistTimer {
        Histogram &hist;
        std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();
        explicit HistTimer(Histogram &h) : hist(h) {}
        HistTimer(const HistTimer &) = delete;
        ~HistTimer() {
            hist.observe(std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count());
        }
    };

    // Singleton instance
    static PrometheusMetrics& getInstance() {
        static PrometheusMetrics instance;
        return instance;
    }

    // Nostr client message counters (messages FROM clients TO relay)
    LabeledCounter nostrClientMessages;
    
    // Nostr relay message counters (messages FROM relay TO clients)
    LabeledCounter nostrRelayMessages;
    
    // Nostr event counters (by kind)
    LabeledCounter nostrEventsByKind;

    std::atomic<uint64_t> ephemeralStoreEvents{0};
    std::atomic<uint64_t> ephemeralStoreBytes{0};
    std::atomic<uint64_t> ephemeralStorePins{0};
    std::atomic<uint64_t> ephemeralStorePinnedEntries{0};
    std::atomic<uint64_t> ephemeralStoreJournalEntries{0};
    std::atomic<uint64_t> ephemeralStoreJournalBytes{0};
    std::atomic<uint64_t> ephemeralStoreInFlight{0};

    // NIP-42 AUTH adoption probe (aggregate only; no IPs/pubkeys)
    std::atomic<uint64_t> wsConnections{0};
    std::atomic<uint64_t> wsActiveConnections{0};
    std::atomic<uint64_t> authChallenges{0};
    std::atomic<uint64_t> authSuccess{0};
    std::atomic<uint64_t> authFail{0};
    std::atomic<uint64_t> connLimitIPRejects{0};
    std::atomic<uint64_t> connLimitHighWotRejects{0};

    // Negentropy throttling and scan cost
    std::atomic<uint64_t> negRateLimited{0};
    std::atomic<uint64_t> negQueries{0};
    std::atomic<uint64_t> negEventsTotal{0};
    Histogram negQuerySeconds;

    // Relay writer/ingester timing
    Histogram writerPluginSeconds;   // writePolicy plugin RTT, per offered EVENT
    Histogram writerWriteSeconds;    // writeEvents() + LMDB commit per flush
    Histogram ingesterEventSeconds;  // EVENT parse + signature + duplicate checks
    std::atomic<uint64_t> writerBatchMsgsLast{0};
    std::atomic<uint64_t> writerBatchMsgsTotal{0};
    std::atomic<uint64_t> writerBatchesTotal{0};
    std::atomic<uint64_t> writerFlushMsgsLast{0};
    std::atomic<uint64_t> writerFlushMsgsTotal{0};
    std::atomic<uint64_t> writerFlushesTotal{0};


    // Generate Prometheus text format output
    std::string render() const {
        std::ostringstream out;
        
        // Client messages
        out << "# HELP nostr_client_messages_total Total number of Nostr client messages by verb\n";
        out << "# TYPE nostr_client_messages_total counter\n";
        auto clientMsgs = nostrClientMessages.getAll();
        for (const auto& [verb, count] : clientMsgs) {
            out << "nostr_client_messages_total{verb=\"" << verb << "\"} " << count << "\n";
        }
        
        // Relay messages
        out << "# HELP nostr_relay_messages_total Total number of Nostr relay messages by verb\n";
        out << "# TYPE nostr_relay_messages_total counter\n";
        auto relayMsgs = nostrRelayMessages.getAll();
        for (const auto& [verb, count] : relayMsgs) {
            out << "nostr_relay_messages_total{verb=\"" << verb << "\"} " << count << "\n";
        }
        
        // Events by kind
        out << "# HELP nostr_events_total Total number of Nostr events by kind\n";
        out << "# TYPE nostr_events_total counter\n";
        auto events = nostrEventsByKind.getAll();
        for (const auto& [kind, count] : events) {
            out << "nostr_events_total{kind=\"" << kind << "\"} " << count << "\n";
        }

        out << "# HELP nostr_ephemeral_store_events Resident RAM ephemeral events\n";
        out << "# TYPE nostr_ephemeral_store_events gauge\n";
        out << "nostr_ephemeral_store_events " << ephemeralStoreEvents.load() << "\n";
        out << "# HELP nostr_ephemeral_store_bytes Charged resident RAM ephemeral bytes\n";
        out << "# TYPE nostr_ephemeral_store_bytes gauge\n";
        out << "nostr_ephemeral_store_bytes " << ephemeralStoreBytes.load() << "\n";
        out << "# HELP nostr_ephemeral_store_pins Live ephemeral query pins\n";
        out << "# TYPE nostr_ephemeral_store_pins gauge\n";
        out << "nostr_ephemeral_store_pins " << ephemeralStorePins.load() << "\n";
        out << "# HELP nostr_ephemeral_store_pinned_entries Entries captured by live query pins\n";
        out << "# TYPE nostr_ephemeral_store_pinned_entries gauge\n";
        out << "nostr_ephemeral_store_pinned_entries " << ephemeralStorePinnedEntries.load() << "\n";
        out << "# HELP nostr_ephemeral_store_journal_entries Publications retained for query handoff\n";
        out << "# TYPE nostr_ephemeral_store_journal_entries gauge\n";
        out << "nostr_ephemeral_store_journal_entries " << ephemeralStoreJournalEntries.load() << "\n";
        out << "# HELP nostr_ephemeral_store_journal_bytes Charged bytes retained for query handoff\n";
        out << "# TYPE nostr_ephemeral_store_journal_bytes gauge\n";
        out << "nostr_ephemeral_store_journal_bytes " << ephemeralStoreJournalBytes.load() << "\n";
        out << "# HELP nostr_ephemeral_store_inflight Publications not processed by every ReqMonitor\n";
        out << "# TYPE nostr_ephemeral_store_inflight gauge\n";
        out << "nostr_ephemeral_store_inflight " << ephemeralStoreInFlight.load() << "\n";

        out << "# HELP nostr_ws_connections_total WebSocket connections (loopback excluded)\n";
        out << "# TYPE nostr_ws_connections_total counter\n";
        out << "nostr_ws_connections_total " << wsConnections.load() << "\n";
        out << "# HELP nostr_ws_active_connections_total Connections that sent at least one REQ/COUNT/EVENT (loopback excluded)\n";
        out << "# TYPE nostr_ws_active_connections_total counter\n";
        out << "nostr_ws_active_connections_total " << wsActiveConnections.load() << "\n";
        out << "# HELP nostr_auth_challenges_total NIP-42 AUTH challenges sent\n";
        out << "# TYPE nostr_auth_challenges_total counter\n";
        out << "nostr_auth_challenges_total " << authChallenges.load() << "\n";
        out << "# HELP nostr_auth_success_total Successful NIP-42 AUTH commands\n";
        out << "# TYPE nostr_auth_success_total counter\n";
        out << "nostr_auth_success_total " << authSuccess.load() << "\n";
        out << "# HELP nostr_auth_fail_total Failed NIP-42 AUTH commands\n";
        out << "# TYPE nostr_auth_fail_total counter\n";
        out << "nostr_auth_fail_total " << authFail.load() << "\n";
        out << "# HELP nostr_conn_limit_rejects_total WebSocket connections closed by connection limits\n";
        out << "# TYPE nostr_conn_limit_rejects_total counter\n";
        out << "nostr_conn_limit_rejects_total{scope=\"ip\"} " << connLimitIPRejects.load() << "\n";
        out << "nostr_conn_limit_rejects_total{scope=\"pubkey\"} " << connLimitHighWotRejects.load() << "\n";

        out << "# HELP nostr_negentropy_rate_limited_total NEG-OPEN/NEG-MSG rejected by NEG rate limits\n";
        out << "# TYPE nostr_negentropy_rate_limited_total counter\n";
        out << "nostr_negentropy_rate_limited_total " << negRateLimited.load() << "\n";
        out << "# HELP nostr_negentropy_queries_total Completed stateful NEG-OPEN query scans\n";
        out << "# TYPE nostr_negentropy_queries_total counter\n";
        out << "nostr_negentropy_queries_total " << negQueries.load() << "\n";
        out << "# HELP nostr_negentropy_events_total Events matched by stateful NEG-OPEN query scans\n";
        out << "# TYPE nostr_negentropy_events_total counter\n";
        out << "nostr_negentropy_events_total " << negEventsTotal.load() << "\n";
        negQuerySeconds.render(out, "nostr_negentropy_query_seconds",
            "Elapsed time from stateful NEG-OPEN acceptance to scan completion including query queue wait (seconds)");
        

        // Writer/ingester timing
        writerPluginSeconds.render(out, "nostr_writer_plugin_seconds",
            "Write-policy plugin round-trip per offered EVENT (seconds)");
        writerWriteSeconds.render(out, "nostr_writer_write_seconds",
            "writeEvents plus LMDB commit per writer flush (seconds)");
        ingesterEventSeconds.render(out, "nostr_ingester_event_seconds",
            "Ingester EVENT parse/verify time per event (seconds)");

        out << "# HELP nostr_writer_batch_msgs_last Messages delivered by the last writer pop_all()\n";
        out << "# TYPE nostr_writer_batch_msgs_last gauge\n";
        out << "nostr_writer_batch_msgs_last " << writerBatchMsgsLast.load() << "\n";
        out << "# HELP nostr_writer_batch_msgs_total Messages delivered to the writer\n";
        out << "# TYPE nostr_writer_batch_msgs_total counter\n";
        out << "nostr_writer_batch_msgs_total " << writerBatchMsgsTotal.load() << "\n";
        out << "# HELP nostr_writer_batches_total Writer pop_all() batches\n";
        out << "# TYPE nostr_writer_batches_total counter\n";
        out << "nostr_writer_batches_total " << writerBatchesTotal.load() << "\n";
        out << "# HELP nostr_writer_flush_msgs_last Accepted messages in the last writer LMDB flush\n";
        out << "# TYPE nostr_writer_flush_msgs_last gauge\n";
        out << "nostr_writer_flush_msgs_last " << writerFlushMsgsLast.load() << "\n";
        out << "# HELP nostr_writer_flush_msgs_total Accepted messages committed by writer flushes\n";
        out << "# TYPE nostr_writer_flush_msgs_total counter\n";
        out << "nostr_writer_flush_msgs_total " << writerFlushMsgsTotal.load() << "\n";
        out << "# HELP nostr_writer_flushes_total Writer LMDB flushes\n";
        out << "# TYPE nostr_writer_flushes_total counter\n";
        out << "nostr_writer_flushes_total " << writerFlushesTotal.load() << "\n";

        return out.str();
    }

private:
    PrometheusMetrics() = default;
    PrometheusMetrics(const PrometheusMetrics&) = delete;
    PrometheusMetrics& operator=(const PrometheusMetrics&) = delete;
};

// Convenience macros for incrementing metrics
#define PROM_INC_CLIENT_MSG(verb) PrometheusMetrics::getInstance().nostrClientMessages.inc(verb)
#define PROM_INC_RELAY_MSG(verb) PrometheusMetrics::getInstance().nostrRelayMessages.inc(verb)
#define PROM_INC_EVENT_KIND(kind) PrometheusMetrics::getInstance().nostrEventsByKind.inc(kind)
