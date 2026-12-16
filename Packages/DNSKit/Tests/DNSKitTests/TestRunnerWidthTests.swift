import Foundation
import Testing

/// The suite holds timing assertions that are valid only when a suspended test resumes promptly. Swift Testing starts every
/// test at once by default, and then a resumed test waits behind several hundred queued ones (1.2–2.8 s observed), so those
/// assertions measured the queue and failed intermittently. `Scripts/test-package.sh` bounds the number of tests running at
/// once to the core count. This test makes a run without that bound fail at once, with the reason, instead of at random.
@Suite struct TestRunnerWidthTests {
    @Test func theSuiteRunsWithABoundedNumberOfTestsAtOnce() {
        let cores = ProcessInfo.processInfo.activeProcessorCount
        let width = ProcessInfo.processInfo.environment["SWT_EXPERIMENTAL_MAXIMUM_PARALLELIZATION_WIDTH"].flatMap { Int($0) }
        #expect(width.map { (1...cores).contains($0) } == true,
                "Run the package tests with Scripts/test-package.sh, which bounds the tests running at once to the \(cores) cores, so the timing tests measure the code and not the queue. Width now: \(width.map(String.init) ?? "unbounded")")
    }
}
