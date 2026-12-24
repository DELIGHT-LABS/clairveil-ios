private let redactedMarker = "<redacted>"

private func redactedDescription<Secret>(_ type: Secret.Type) -> String {
    "\(type)(\(redactedMarker))"
}

private func redactedMirror<Secret>(_ secret: Secret) -> Mirror {
    Mirror(secret, children: [], displayStyle: .struct)
}

extension PrivacyMaterial: CustomStringConvertible, CustomReflectable {
    public var description: String { redactedDescription(Self.self) }
    public var customMirror: Mirror { redactedMirror(self) }
}

extension KeyPair: CustomStringConvertible, CustomReflectable {
    public var description: String { redactedDescription(Self.self) }
    public var customMirror: Mirror { redactedMirror(self) }
}

extension ClairveilKeySet: CustomStringConvertible, CustomReflectable {
    public var description: String { redactedDescription(Self.self) }
    public var customMirror: Mirror { redactedMirror(self) }
}

extension Note: CustomStringConvertible, CustomReflectable {
    public var description: String { redactedDescription(Self.self) }
    public var customMirror: Mirror { redactedMirror(self) }
}

extension StoredFoundNote: CustomStringConvertible, CustomReflectable {
    public var description: String { redactedDescription(Self.self) }
    public var customMirror: Mirror { redactedMirror(self) }
}

extension StoredFoundNote.StoredNote: CustomStringConvertible, CustomReflectable {
    var description: String { redactedDescription(Self.self) }
    var customMirror: Mirror { redactedMirror(self) }
}

extension SecretBytes: CustomStringConvertible, CustomReflectable {
    public var description: String { redactedDescription(Self.self) }
    public var customMirror: Mirror { redactedMirror(self) }
}
