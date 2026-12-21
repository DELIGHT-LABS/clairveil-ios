import Foundation
import XCTest
@testable import ClairveilCore

final class PrivacyFileStorageTests: XCTestCase {
    private let identityKey = "identity-1"
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private var storage: PrivacyFileStorage {
        PrivacyFileStorage(directory: directory, protection: .completeUntilFirstUserAuthentication)
    }

    private func projection(height: Int) -> WalletProjection {
        WalletProjection(cursor: PrivacyScanCursorV1(height: height, globalSequence: height, outputIndex: 0), validation: .initial, notes: [])
    }

    func testAnAbsentProjectionLoadsAsNothingAndSavesFromNoRevision() async throws {
        let store = storage.walletProjectionStore(identityKey: identityKey)
        let absent = try await store.load()
        XCTAssertNil(absent)
        let saved = try await store.save(projection(height: 3), expectedRevision: nil)
        XCTAssertEqual(saved.revision, 1)
        let reopened = try await storage.walletProjectionStore(identityKey: identityKey).load()
        XCTAssertEqual(reopened, saved)
    }

    func testAProjectionSaveFromAStaleRevisionIsRejected() async throws {
        let first = storage.walletProjectionStore(identityKey: identityKey)
        let second = storage.walletProjectionStore(identityKey: identityKey)
        let base = try await first.save(projection(height: 1), expectedRevision: nil)
        _ = try await first.save(projection(height: 2), expectedRevision: base.revision)
        await assertClairveilError(.projectionRevisionConflict, "wallet projection revision 2 differs from expected 1") {
            try await second.save(projection(height: 5), expectedRevision: base.revision)
        }
        let stored = try await second.load()
        XCTAssertEqual(stored?.projection.cursor.height, 2)
    }

    func testAStoreThatDoesNotDecodeFailsAsCorruptInsteadOfLoadingEmpty() async throws {
        let projectionStore = storage.walletProjectionStore(identityKey: identityKey)
        let reservationStore = storage.reservationStore(identityKey: identityKey)
        _ = try await projectionStore.save(projection(height: 1), expectedRevision: nil)
        _ = try await reservationStore.update { try $0.reserve([ReservationScenario.input("r-1", lookupKey: "lk-1")], now: ReservationScenario.now) }
        for file in try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) where file.pathExtension == "json" {
            try Data("{".utf8).write(to: file)
        }
        do {
            _ = try await projectionStore.load()
            XCTFail("expected a corrupt projection store")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, .storeCorrupt)
        }
        do {
            _ = try await reservationStore.read()
            XCTFail("expected a corrupt reservation store")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, .storeCorrupt)
        }
    }

    private func projectionFile() throws -> URL {
        try XCTUnwrap(try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            .first { $0.lastPathComponent.hasSuffix(".projection.json") })
    }

    func testDiscardingACorruptProjectionRemovesOnlyAFileThatDoesNotDecode() async throws {
        let store = storage.walletProjectionStore(identityKey: identityKey)
        let saved = try await store.save(projection(height: 1), expectedRevision: nil)
        try await store.discardCorrupt()
        let kept = try await store.load()
        XCTAssertEqual(kept, saved)

        try Data("{".utf8).write(to: try projectionFile())
        try await store.discardCorrupt()

        let discarded = try await store.load()
        XCTAssertNil(discarded)
    }

    func testAProjectionFileThatCannotBeReadIsUnreadableAndIsNotDiscarded() async throws {
        let store = storage.walletProjectionStore(identityKey: identityKey)
        _ = try await store.save(projection(height: 1), expectedRevision: nil)
        let file = try projectionFile()
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createDirectory(at: file, withIntermediateDirectories: false)

        await assertClairveilErrorCode(.storeUnreadable) { try await store.load() }
        await assertClairveilErrorCode(.storeUnreadable) { try await store.discardCorrupt() }

        var isDirectory: ObjCBool = false
        XCTAssertTrue(FileManager.default.fileExists(atPath: file.path, isDirectory: &isDirectory))
        XCTAssertTrue(isDirectory.boolValue)
    }

    func testReservationsSurviveReopeningAndLiveApartFromTheProjection() async throws {
        let reservations = storage.reservationStore(identityKey: identityKey)
        _ = try await reservations.update { try $0.reserve([ReservationScenario.input("r-1", lookupKey: "lk-1")], now: ReservationScenario.now) }
        _ = try await storage.walletProjectionStore(identityKey: identityKey).save(projection(height: 1), expectedRevision: nil)
        let files = try FileManager.default.contentsOfDirectory(atPath: directory.path).filter { $0.hasSuffix(".json") }.sorted()
        XCTAssertEqual(files.count, 2)
        XCTAssertFalse(files.contains { $0.contains(identityKey) })
        let reopened = try await storage.reservationStore(identityKey: identityKey).read()
        XCTAssertEqual(reopened.reservations["r-1"]?.status, .reserved)
        let other = try await storage.reservationStore(identityKey: "identity-2").read()
        XCTAssertTrue(other.reservations.isEmpty)
    }

    func testReadingAnEmptyStoreWritesNoLedger() async throws {
        let ledger = try await storage.reservationStore(identityKey: identityKey).read()

        XCTAssertTrue(ledger.reservations.isEmpty)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path).filter { $0.hasSuffix(".json") }, [])
    }

    func testMarkingReservedNotesWritesNoLedger() async throws {
        let lifecycle = try SpendLifecycleScenario.lifecycle(FakePrivacyChain(), store: storage.reservationStore(identityKey: identityKey),
                                                             at: ReservationScenario.now)

        let marked = try await lifecycle.markingReserved([try SpendLifecycleScenario.note()])

        XCTAssertEqual(marked.map(\.reservationID), [nil])
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path).filter { $0.hasSuffix(".json") }, [])
    }

    private static let lockHeldNanoseconds: UInt64 = 300_000_000

    private final class Completion: @unchecked Sendable {
        private let lock = NSLock()
        private var done = false
        var isDone: Bool { lock.withLock { done } }
        func finish() { lock.withLock { done = true } }
    }

    func testAReservationReadWaitsForTheFileLockLikeGo() async throws {
        let store = storage.reservationStore(identityKey: identityKey)
        _ = try await store.read()
        let lockName = try XCTUnwrap(try FileManager.default.contentsOfDirectory(atPath: directory.path).first { $0.hasSuffix(".reservations.json.lock") })
        let descriptor = open(directory.appendingPathComponent(lockName).path, O_RDWR)
        XCTAssertGreaterThanOrEqual(descriptor, 0)
        defer { close(descriptor) }
        XCTAssertEqual(flock(descriptor, LOCK_EX), 0)

        let completion = Completion()
        let reading = Task.detached { _ = try await store.read(); completion.finish() }
        try await Task.sleep(nanoseconds: Self.lockHeldNanoseconds)
        XCTAssertFalse(completion.isDone)

        XCTAssertEqual(flock(descriptor, LOCK_UN), 0)
        try await reading.value
        XCTAssertTrue(completion.isDone)
    }

    func testAFailedLedgerChangeLeavesTheFileUntouched() async throws {
        let reservations = storage.reservationStore(identityKey: identityKey)
        _ = try await reservations.update { try $0.reserve([ReservationScenario.input("r-1", lookupKey: "lk-1")], now: ReservationScenario.now) }
        do {
            try await reservations.update { ledger in
                try ledger.release("r-1", now: ReservationScenario.now)
                try ledger.release("r-1", now: ReservationScenario.now)
            }
            XCTFail("expected the second release to fail")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, .reservationCompareAndSetFailed)
        }
        let stored = try await storage.reservationStore(identityKey: identityKey).read()
        XCTAssertEqual(stored.reservations["r-1"]?.status, .reserved)
    }

    func testEveryStoreFileIsOwnerOnlyAndLeavesNoTemporaryFile() async throws {
        let ownerOnly = 0o600
        _ = try await storage.reservationStore(identityKey: identityKey).update {
            try $0.reserve([ReservationScenario.input("r-1", lookupKey: "lk-1")], now: ReservationScenario.now)
        }
        _ = try await storage.walletProjectionStore(identityKey: identityKey).save(projection(height: 1), expectedRevision: nil)

        let files = try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted()
        XCTAssertTrue(files.allSatisfy { !$0.hasPrefix(".") }, "\(files)")
        for file in files {
            let attributes = try FileManager.default.attributesOfItem(atPath: directory.appendingPathComponent(file).path)
            XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, ownerOnly, file)
        }
    }

    func testTheProjectionFileAddsOnlyTheScanValidationAndTheRevisionToGoWalletV3() async throws {
        _ = try await storage.walletProjectionStore(identityKey: identityKey).save(.genesis, expectedRevision: nil)

        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil).filter { $0.pathExtension == "json" }
        let file = try XCTUnwrap(files.first)
        XCTAssertEqual(files.count, 1)
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: try Data(contentsOf: file)) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["version", "last_height", "scan_validation", "notes", "projection_revision"])
    }
}
