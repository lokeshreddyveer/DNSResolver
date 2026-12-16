import DNSCore
import Foundation

public struct BenchmarkCandidate: Identifiable, Sendable, Hashable {
    public let id: String
    public let name: String
    public let endpoint: ResolverEndpoint
    public init(id: String, name: String, endpoint: ResolverEndpoint) {
        self.id = id; self.name = name; self.endpoint = endpoint
    }
}

public struct BenchmarkResult: Identifiable, Sendable, Equatable {
    public let id: String
    public let name: String
    public let coldMs: Double?
    public let warmMedianMs: Double?
    public let warmP95Ms: Double?
    public let successRate: Double
    public let lastError: String?
}

/// Bounded, cancellable, on-demand benchmark. Cold = first query for a unique name
/// (forces recursion). Warm = repeated query for a popular name.
public enum ResolverBenchmark {
    public static func run(
        candidates: [BenchmarkCandidate],
        warmSamples: Int = 5,
        maxConcurrent: Int = 2,
        probe: ResolverProbe = ResolverProbe(timeout: .seconds(3))
    ) async -> [BenchmarkResult] {
        let limit = max(1, min(maxConcurrent, 4))
        var results: [BenchmarkResult] = []
        await withTaskGroup(of: BenchmarkResult.self) { group in
            var it = candidates.makeIterator()
            var running = 0
            func next() {
                guard !Task.isCancelled, let c = it.next() else { return }
                running += 1
                group.addTask { await measure(c, warmSamples: warmSamples, probe: probe) }
            }
            for _ in 0..<limit { next() }
            while let r = await group.next() {
                running -= 1
                results.append(r)
                next()
            }
        }
        let order = Dictionary(candidates.enumerated().map { ($1.id, $0) }, uniquingKeysWith: { first, _ in first })
        return results.sorted { (order[$0.id] ?? 0) < (order[$1.id] ?? 0) }
    }

    static func measure(_ c: BenchmarkCandidate, warmSamples: Int, probe: ResolverProbe) async -> BenchmarkResult {
        var attempts = 0, successes = 0
        var lastError: String?
        var cold: Double?
        var warm: [Double] = []

        attempts += 1
        do {
            cold = try await probe.measure(c.endpoint, name: "b\(UInt32.random(in: 0...UInt32.max)).example.com")
            successes += 1
        } catch { lastError = error.localizedDescription }

        for _ in 0..<max(0, warmSamples) {
            if Task.isCancelled { break }
            attempts += 1
            do {
                warm.append(try await probe.measure(c.endpoint, name: "example.com"))
                successes += 1
            } catch { lastError = error.localizedDescription }
        }
        return BenchmarkResult(
            id: c.id, name: c.name, coldMs: cold,
            warmMedianMs: Stats.median(warm), warmP95Ms: Stats.percentile(warm, 95),
            successRate: attempts == 0 ? 0 : Double(successes) / Double(attempts), lastError: lastError)
    }
}
