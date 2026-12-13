import Foundation
import Observation

@MainActor
@Observable
final class ExpiredKeyRefresher {
    enum RowState: Equatable {
        case idle
        case fetching
        case updated
        case alreadyCurrent
        case notPublished
        case failed(String)
    }

    private(set) var rowState: [String: RowState] = [:]
    private(set) var isRunning = false

    private let service: KeyserverRefreshService
    private let maxConcurrent: Int
    private var currentTask: Task<Void, Never>?

    /// Called on the main actor when a run ends (finished or cancelled), so
    /// the owner can reload its key list.
    var onFinished: (() -> Void)?

    init(service: KeyserverRefreshService = KeyserverRefreshService(),
         maxConcurrent: Int = 4)
    {
        self.service = service
        self.maxConcurrent = maxConcurrent
    }

    func start(keys: [GPGKeyInfo]) {
        guard !isRunning else { return }
        isRunning = true
        for key in keys {
            rowState[key.fingerprint] = .idle
        }
        currentTask = Task { [weak self] in
            guard let self else { return }
            await run(keys: keys)
            await MainActor.run {
                self.isRunning = false
                self.onFinished?()
            }
        }
    }

    func cancel() {
        currentTask?.cancel()
    }

    func runUntilDone(keys: [GPGKeyInfo]) async {
        start(keys: keys)
        await currentTask?.value
    }

    private func run(keys: [GPGKeyInfo]) async {
        await withTaskGroup(of: Void.self) { group in
            // Windowed TaskGroup: seed maxConcurrent tasks, then add one more
            // each time a slot frees. Caps concurrency without a semaphore.
            var iterator = keys.makeIterator()
            @discardableResult
            func addNext() -> Bool {
                guard !Task.isCancelled, let key = iterator.next() else { return false }
                let service = self.service
                let fp = key.fingerprint
                group.addTask { [weak self] in
                    guard !Task.isCancelled else { return }
                    await MainActor.run { self?.rowState[fp] = .fetching }
                    do {
                        let outcome = try await service.refresh(fingerprint: fp)
                        await MainActor.run { [outcome] in
                            switch outcome {
                            case .updated: self?.rowState[fp] = .updated
                            case .alreadyCurrent: self?.rowState[fp] = .alreadyCurrent
                            case .notPublished: self?.rowState[fp] = .notPublished
                            }
                        }
                    } catch {
                        // Cancelled mid-flight: not a failure, just not done.
                        if Task.isCancelled {
                            await MainActor.run { self?.rowState[fp] = .idle }
                            return
                        }
                        let message = (error as? LocalizedError)?.errorDescription
                            ?? String(describing: error)
                        await MainActor.run { self?.rowState[fp] = .failed(message) }
                    }
                }
                return true
            }

            for _ in 0 ..< maxConcurrent {
                addNext()
            }
            for await _ in group {
                addNext()
            }
        }
    }
}
