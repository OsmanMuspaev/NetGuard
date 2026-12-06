import CryptoKit
import Foundation
import NetGuardCore

private struct SignedConfigurationEnvelope: Codable {
    let schemaVersion: Int
    let savedAt: Date
    let payloadSHA256: String
    let payloadBase64: String
}

/// Atomic, integrity-checked, versioned configuration store with backup/restore
/// and Fail-Closed corruption handling.
public actor ConfigurationStore {
    public let baseDirectory: URL
    public let configURL: URL
    public let backupURL: URL
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init(baseDirectory: URL? = nil) {
        let dir = baseDirectory ?? FileManager.default
            .urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("NetGuard", isDirectory: true)
        self.baseDirectory = dir
        self.configURL = dir.appendingPathComponent("config.json")
        self.backupURL = dir.appendingPathComponent("config.backup.json")

        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        enc.dateEncodingStrategy = .iso8601
        self.encoder = enc

        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        self.decoder = dec
    }

    public func loadOrInitialize() throws -> AppConfiguration {
        let fm = FileManager.default
        if !fm.fileExists(atPath: configURL.path) {
            let defaults = BuiltInRulePacks.defaultConfiguration()
            try save(defaults)
            return defaults
        }
        return try load()
    }

    /// Loads and verifies SHA-256 integrity. Throws `.configurationCorrupted` on tamper/corruption
    /// so the caller enforces Fail-Closed rather than silently reverting to Direct.
    public func load() throws -> AppConfiguration {
        let data: Data
        do {
            data = try Data(contentsOf: configURL)
        } catch {
            throw NetGuardError.ioFailure("Failed to read configuration: \(error.localizedDescription)")
        }
        return try decodeAndVerify(data: data)
    }

    public func save(_ configuration: AppConfiguration) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: baseDirectory, withIntermediateDirectories: true)

        var versioned = configuration
        versioned.schemaVersion = AppConfiguration.currentSchemaVersion
        let payloadData = try encoder.encode(versioned)
        let hash = sha256Hex(payloadData)

        let envelope = SignedConfigurationEnvelope(
            schemaVersion: AppConfiguration.currentSchemaVersion,
            savedAt: Date(),
            payloadSHA256: hash,
            payloadBase64: payloadData.base64EncodedString()
        )
        let envelopeData = try encoder.encode(envelope)

        // Preserve existing valid config as backup before atomic replace
        if fm.fileExists(atPath: configURL.path) {
            try? fm.removeItem(at: backupURL)
            try? fm.copyItem(at: configURL, to: backupURL)
        }

        try envelopeData.write(to: configURL, options: [.atomic])
    }

    public func restoreFromBackup() throws -> AppConfiguration {
        let data = try Data(contentsOf: backupURL)
        let config = try decodeAndVerify(data: data)
        try save(config)
        return config
    }

    public func exportConfiguration(_ configuration: AppConfiguration) throws -> Data {
        // Secrets are stored only in Keychain; exported JSON contains only Keychain references.
        try encoder.encode(configuration)
    }

    public func importConfiguration(from data: Data) throws -> AppConfiguration {
        let config = try decoder.decode(AppConfiguration.self, from: data)
        guard config.schemaVersion <= AppConfiguration.currentSchemaVersion else {
            throw NetGuardError.configurationMigrationFailed(
                from: config.schemaVersion,
                to: AppConfiguration.currentSchemaVersion,
                reason: "Configuration schema version \(config.schemaVersion) is newer than supported v\(AppConfiguration.currentSchemaVersion)"
            )
        }
        let migrated = try migrate(config)
        try save(migrated)
        return migrated
    }

    private func decodeAndVerify(data: Data) throws -> AppConfiguration {
        let envelope: SignedConfigurationEnvelope
        do {
            envelope = try decoder.decode(SignedConfigurationEnvelope.self, from: data)
        } catch {
            throw NetGuardError.configurationCorrupted(reason: "Envelope JSON decode failed: \(error.localizedDescription)")
        }
        guard let payloadData = Data(base64Encoded: envelope.payloadBase64) else {
            throw NetGuardError.configurationCorrupted(reason: "Invalid Base64 payload")
        }
        let computedHash = sha256Hex(payloadData)
        guard computedHash == envelope.payloadSHA256 else {
            throw NetGuardError.configurationCorrupted(reason: "SHA-256 integrity mismatch")
        }
        let config: AppConfiguration
        do {
            config = try decoder.decode(AppConfiguration.self, from: payloadData)
        } catch {
            throw NetGuardError.configurationCorrupted(reason: "Payload schema decode failed: \(error.localizedDescription)")
        }
        return try migrate(config)
    }

    private func migrate(_ config: AppConfiguration) throws -> AppConfiguration {
        var current = config
        if current.schemaVersion < AppConfiguration.currentSchemaVersion {
            current.schemaVersion = AppConfiguration.currentSchemaVersion
        }
        return current
    }

    private func sha256Hex(_ data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}

/// Memory-bounded ring store for security events and connection telemetry (safe for 8 GB RAM Macs).
public actor BoundedEventStore {
    private var maxEntries: Int
    private var securityEvents: [SecurityEvent] = []
    private var connectionRecords: [ConnectionRecord] = []

    public init(maxEntries: Int = 2000) {
        self.maxEntries = max(100, maxEntries)
    }

    public func setMaxEntries(_ limit: Int) {
        maxEntries = max(100, limit)
        trimIfNeeded()
    }

    public func record(event: SecurityEvent) {
        securityEvents.append(event)
        trimIfNeeded()
    }

    public func record(connection: ConnectionRecord) {
        connectionRecords.append(connection)
        trimIfNeeded()
    }

    public func updateConnection(id: UUID, state: ConnectionState, bytesSent: UInt64, bytesReceived: UInt64) {
        if let idx = connectionRecords.firstIndex(where: { $0.id == id }) {
            connectionRecords[idx].state = state
            connectionRecords[idx].bytesSent = bytesSent
            connectionRecords[idx].bytesReceived = bytesReceived
        }
    }

    public func recentEvents(limit: Int = 200) -> [SecurityEvent] {
        Array(securityEvents.suffix(limit).reversed())
    }

    public func recentConnections(limit: Int = 500) -> [ConnectionRecord] {
        Array(connectionRecords.suffix(limit).reversed())
    }

    public func clearAll() {
        securityEvents.removeAll()
        connectionRecords.removeAll()
    }

    private func trimIfNeeded() {
        if securityEvents.count > maxEntries {
            securityEvents.removeFirst(securityEvents.count - maxEntries)
        }
        if connectionRecords.count > maxEntries {
            connectionRecords.removeFirst(connectionRecords.count - maxEntries)
        }
    }
}
