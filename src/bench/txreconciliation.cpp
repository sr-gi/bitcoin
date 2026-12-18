// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <minisketch.h>
#include <node/minisketchwrapper.h>
#include <node/txreconciliation_impl.h>
#include <random.h>

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <vector>

using namespace node;

// Reconciliation cost is dominated by sketch decoding, whose complexity is quadratic in the sketch
// capacity (see src/minisketch/README.md). The capacity is chosen by the sending peer, so these
// benchmarks bound the work a single message can impose on the message processing thread. Capacities
// span from a typical round up to MAX_SKETCH_CAPACITY, the most we decode from a single sketch.
//
// Elements are random, like real short ids: structured inputs (e.g. small consecutive integers)
// decode several times faster and would understate the cost.
static void ReconcileSketchDecode(benchmark::Bench& bench, uint32_t capacity, bool decodable)
{
    FastRandomContext rng{/*fDeterministic=*/true};

    // The most a sketch with "capacity" can decode within the protocol's false-positive margin
    const size_t max_elements{minisketch_compute_max_elements(RECON_FIELD_SIZE, capacity, RECON_FALSE_POSITIVE_COEF)};

    // Decodable: the symmetric difference exactly fills the sketch, so decoding does the full amount
    // of work and succeeds. Not decodable: the peer sent random bytes, which fail to decode at full
    // degree and cost even more.
    Minisketch local_sketch{MakeMinisketch32(capacity)};
    for (size_t i = 0; i < max_elements; ++i) local_sketch.Add(1 + rng.randrange(0xFFFFFFFF));
    Minisketch remote_sketch{MakeMinisketch32(capacity)};
    if (!decodable) {
        std::vector<uint8_t> garbage(capacity * BYTES_PER_SKETCH_CAPACITY);
        for (auto& byte : garbage) byte = rng.randbits<8>();
        remote_sketch.Deserialize(garbage);
    }

    bench.batch(max_elements).unit("element").run([&] {
        Minisketch merged{local_sketch};
        merged.Merge(remote_sketch);
        std::vector<uint64_t> differences(max_elements);
        const bool decoded{merged.Decode(differences)};
        assert(decoded == decodable);
    });
}

// A typical round: at ~7 tx/s over the 30s reconciliation interval both sets hold ~210 txs, and
// EstimateSketchCapacity with q=0.25 yields ceil(0.25 * 210) + 1 ~= 54.
static void ReconcileSketchDecodeTypical(benchmark::Bench& bench) { ReconcileSketchDecode(bench, 54, /*decodable=*/true); }
static void ReconcileSketchDecodeMaxCapacity(benchmark::Bench& bench) { ReconcileSketchDecode(bench, MAX_SKETCH_CAPACITY, /*decodable=*/true); }
static void ReconcileSketchDecodeFailMaxCapacity(benchmark::Bench& bench) { ReconcileSketchDecode(bench, MAX_SKETCH_CAPACITY, /*decodable=*/false); }

// Responder cost: building a sketch (linear in capacity per element)
static void ReconcileSketchConstruct(benchmark::Bench& bench, uint32_t capacity)
{
    FastRandomContext rng{/*fDeterministic=*/true};
    std::vector<uint64_t> elements(capacity);
    for (auto& element : elements) element = 1 + rng.randrange(0xFFFFFFFF);

    bench.batch(capacity).unit("element").run([&] {
        Minisketch sketch{MakeMinisketch32(capacity)};
        for (const auto element : elements) sketch.Add(element);
        ankerl::nanobench::doNotOptimizeAway(sketch.Serialize());
    });
}

static void ReconcileSketchConstructMaxCapacity(benchmark::Bench& bench) { ReconcileSketchConstruct(bench, MAX_SKETCH_CAPACITY); }

BENCHMARK(ReconcileSketchDecodeTypical);
BENCHMARK(ReconcileSketchDecodeMaxCapacity);
BENCHMARK(ReconcileSketchDecodeFailMaxCapacity);
BENCHMARK(ReconcileSketchConstructMaxCapacity);
