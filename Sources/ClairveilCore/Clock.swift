import Foundation

public typealias ClairveilClock = @Sendable () -> Date

public let systemClock: ClairveilClock = { Date() }

func unixSeconds(_ date: Date) -> Int64 {
    Int64(date.timeIntervalSince1970)
}
