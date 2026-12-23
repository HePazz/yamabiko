// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import Foundation
import NetworkExtension
import Yamabiko

/// A lane, as the core reports it: a name for a choice of exit.
struct Lane: Identifiable, Equatable {
  let name: String
  let exit: String  // the node it is set to
  let on: String  // the node that has its new connections; empty: closed
  let closed: Bool
  var id: String { name }
}

/// The VPN configuration the system keeps for this application, the
/// configuration text behind it, and what the running tunnel says of itself.
/// The tunnel runs in the extension's process: it is asked through provider
/// messages, which reach nobody but this application's own extension.
@MainActor
final class TunnelModel: ObservableObject {
  @Published var config: String = ""
  @Published private(set) var status: NEVPNStatus = .invalid
  @Published private(set) var busy = false
  @Published var problem: String?
  @Published private(set) var active = ""
  @Published private(set) var exits: [String] = []
  @Published private(set) var lanes: [Lane] = []
  @Published private(set) var bytesUp: Int64 = 0
  @Published private(set) var bytesDown: Int64 = 0
  /// Tunnel-measured RTT and loss from /status stats (fix2): the
  /// tunnel's own measurement, no extra probe packets. nil until a
  /// status answer arrives, shown as --.
  @Published private(set) var rttMs: Double?
  @Published private(set) var lossPct: Double?
  @Published private(set) var log: [String] = []
  /// Diagnosis of the last status request, shown on screen: why the
  /// exit and byte counts are what they are (fix1).
  @Published private(set) var diag: String = "diag: not asked yet"
  /// App-side log lines with timestamps, for the copy-log button.
  /// Never contains the configuration text or any password.
  @Published private(set) var appLog: [String] = []

  func note(_ text: String) {
    let f = DateFormatter()
    f.dateFormat = "HH:mm:ss"
    appLog.append("[\(f.string(from: Date()))] \(text)")
    if appLog.count > 500 { appLog.removeFirst(appLog.count - 500) }
  }

  /// Everything worth sending back when something is wrong: app log,
  /// core log, version and status. No configuration, no passwords.
  var exportLog: String {
    var lines = ["山彦日志 version=\(version) status=\(status.rawValue) configLen=\(config.count)",
                 "bundle=\(Bundle.main.bundleIdentifier ?? "?") provider=\(providerID)",
                 "diag: \(diag)", "-- app --"]
    lines += appLog
    lines.append("-- core --")
    lines += log
    return lines.joined(separator: "\n")
  }

  /// providerBundleIdentifier in the saved VPN configuration, for
  /// comparing against Bundle.main.bundleIdentifier + ".tunnel" (fix2):
  /// a signing tool that renames one but not the other breaks provider
  /// messages while the tunnel itself may still start from the saved
  /// configuration.
  var providerID: String {
    (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier ?? "?"
  }

  private var manager: NETunnelProviderManager?
  private var observer: NSObjectProtocol?
  private var poll: Task<Void, Never>?

  var version: String { MobileVersion() }
  var connected: Bool { status == .connected }

  // MARK: the configuration text

  private var configFile: URL? {
    FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
      .appendingPathComponent("yamabiko.toml")
  }

  /// Keeps the configuration text for the next launch, in a file only this
  /// application can read, and not while the phone is locked.
  func save() {
    guard let file = configFile else { return }
    do {
      try FileManager.default.createDirectory(
        at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
      try config.data(using: .utf8)?.write(to: file, options: [.atomic, .completeFileProtection])
    } catch {
      problem = error.localizedDescription
    }
  }

  // MARK: the VPN configuration

  /// Reads what was kept, and the VPN configuration if the system has one.
  func load() async {
    if let file = configFile, let text = try? String(contentsOf: file, encoding: .utf8) {
      config = text
    }
    do {
      let all = try await NETunnelProviderManager.loadAllFromPreferences()
      manager = all.first
      if let manager { follow(manager) }
    } catch {
      problem = error.localizedDescription
    }
  }

  private func follow(_ manager: NETunnelProviderManager) {
    status = manager.connection.status
    if let observer { NotificationCenter.default.removeObserver(observer) }
    observer = NotificationCenter.default.addObserver(
      forName: .NEVPNStatusDidChange, object: manager.connection, queue: .main
    ) { [weak self] _ in
      Task { @MainActor in self?.statusChanged() }
    }
    statusChanged()
  }

  private func statusChanged() {
    guard let manager else { return }
    status = manager.connection.status
    if status != .connected { pinged = false }
    note("status=\(status.rawValue) bundle=\(Bundle.main.bundleIdentifier ?? "?") provider=\(providerID)")
    poll?.cancel()
    poll = nil
    if status == .connected {
      poll = Task { [weak self] in
        while !Task.isCancelled {
          await self?.refresh()
          try? await Task.sleep(nanoseconds: 2_000_000_000)
        }
      }
    } else if status == .disconnected || status == .invalid {
      active = ""
      exits = []
      lanes = []
      rttMs = nil
      lossPct = nil
    }
  }

  /// Turns the tunnel on with the configuration as it stands. The keys of its
  /// passwords are derived here: a derivation takes 64 MiB, which this
  /// process has and the extension has not. The system asks the person, the
  /// first time, whether this application may add a VPN configuration.
  func connect() async {
    guard !busy else { return }
    busy = true
    defer { busy = false }
    problem = nil
    save()
    let text = config
    let derived = await Task.detached(priority: .userInitiated) { () -> (String, String?) in
      var error: NSError?
      let keys = MobileDeriveKeys(text, &error)
      return (keys, error?.localizedDescription)
    }.value
    if let failed = derived.1 {
      problem = failed
      return
    }
    do {
      let manager = self.manager ?? NETunnelProviderManager()
      let proto = NETunnelProviderProtocol()
      proto.providerBundleIdentifier = (Bundle.main.bundleIdentifier ?? "") + ".tunnel"
      proto.serverAddress = "yamabiko"  // shown in Settings; the servers are in the configuration
      proto.providerConfiguration = [Shared.configKey: text, Shared.keysKey: derived.0]
      manager.protocolConfiguration = proto
      manager.localizedDescription = "yamabiko"
      manager.isEnabled = true
      try await manager.saveToPreferences()
      try await manager.loadFromPreferences()  // the system's copy is the one that can be started
      self.manager = manager
      follow(manager)
      try manager.connection.startVPNTunnel()
    } catch {
      problem = error.localizedDescription
    }
  }

  func disconnect() {
    manager?.connection.stopVPNTunnel()
  }

  // MARK: asking the tunnel

  private var lastSendProblem = ""
  /// Raw head of the last provider reply, whatever it was (fix2).
  private(set) var lastReplyRaw = ""
  private var pinged = false

  private func send(_ text: String) async -> Data? {
    guard let manager else { lastSendProblem = "no manager"; lastReplyRaw = ""; return nil }
    guard let session = manager.connection as? NETunnelProviderSession else {
      lastSendProblem = "connection is not a tunnel session"
      lastReplyRaw = ""
      return nil
    }
    let data = Data(text.utf8)
    // With a timeout: a provider message that is never answered must not
    // stall the polling loop for good (fix1).
    let (value, why, raw): (Data?, String, String) = await withCheckedContinuation { continuation in
      var resumed = false
      let lock = NSLock()
      func resume(_ value: Data?, _ why: String) {
        lock.lock()
        let first = !resumed
        resumed = true
        lock.unlock()
        if first {
          let raw = value.map { String(data: $0, encoding: .utf8) ?? "<\($0.count) non-utf8 bytes>" } ?? ""
          continuation.resume(returning: (value, why, raw))
        }
      }
      do {
        try session.sendProviderMessage(data) { reply in
          resume(reply, reply == nil ? "provider replied nil" : "")
        }
      } catch {
        resume(nil, "sendProviderMessage threw: \(error.localizedDescription)")
        return
      }
      DispatchQueue.global().asyncAfter(deadline: .now() + 3) {
        resume(nil, "provider did not answer in 3s")
      }
    }
    lastSendProblem = why
    lastReplyRaw = String(raw.prefix(160)).replacingOccurrences(of: "\n", with: " ")
    return value
  }

  /// A request to the core's control plane: the status code and the body.
  private func control(_ method: String, _ target: String) async -> TunnelAnswer? {
    guard let data = await send("control \(method) \(target)") else { return nil }
    return try? JSONDecoder().decode(TunnelAnswer.self, from: data)
  }

  /// Reads the tunnel's status and what it has logged since last time.
  func refresh() async {
    if !pinged {
      pinged = true
      _ = await send("ping")
      note("ping reply: \(lastReplyRaw.isEmpty ? lastSendProblem : lastReplyRaw) bundle=\(Bundle.main.bundleIdentifier ?? "?") provider=\(providerID)")
    }
    if let answer = await control("GET", "/status") {
      if answer.status == 200 {
        take(status: answer.body)
        diag = "diag: status ok active=\(active) up=\(bytesUp) down=\(bytesDown) raw=\(lastReplyRaw)"
        if appLog.last?.contains("status ok") != true { note(diag) }
      } else {
        diag = "diag: status code \(answer.status): \(String(answer.body.prefix(160))) raw=\(lastReplyRaw)"
        note(diag)
      }
    } else {
      diag = "diag: no answer (\(lastSendProblem)) raw=\(lastReplyRaw)"
      note(diag)
    }
    if let data = await send("logs"),
      let text = String(data: data, encoding: .utf8), text.hasPrefix("LOGS\n")
    {
      let body = String(text.dropFirst(5))
      if !body.isEmpty {
        log.append(contentsOf: body.split(separator: "\n").map(String.init))
        if log.count > 400 { log.removeFirst(log.count - 400) }
      }
    }
  }

  private func take(status body: String) {
    guard let data = body.data(using: .utf8),
      let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else { return }
    exits = json["exits"] as? [String] ?? []
    active = json["active"] as? String ?? ""
    if active.isEmpty { active = exits.first ?? "" }
    let stats = json["stats"] as? [String: Any] ?? [:]
    bytesUp = (stats["bytes_up"] as? NSNumber)?.int64Value ?? 0
    bytesDown = (stats["bytes_down"] as? NSNumber)?.int64Value ?? 0
    rttMs = (stats["rtt_ms"] as? NSNumber)?.doubleValue
    lossPct = (stats["loss_pct"] as? NSNumber)?.doubleValue
    lanes = (json["lanes"] as? [[String: Any]] ?? []).map {
      Lane(
        name: $0["name"] as? String ?? "", exit: $0["exit"] as? String ?? "",
        on: $0["on"] as? String ?? "", closed: $0["closed"] as? Bool ?? false)
    }
  }

  /// Moves to another exit or node, or sets a lane to one, without a restart:
  /// the connections under way finish where they are.
  func move(to exit: String, lane: String? = nil) async {
    guard !busy else { return }
    busy = true
    defer { busy = false }
    var target = "/switch?exit=" + escaped(exit)
    if let lane { target += "&lane=" + escaped(lane) }
    guard let answer = await control("POST", target) else {
      problem = "the tunnel did not answer"
      return
    }
    if answer.status == 200 {
      take(status: answer.body)
    } else {
      problem = answer.body.trimmingCharacters(in: .whitespacesAndNewlines)
    }
  }

  private func escaped(_ text: String) -> String {
    var allowed = CharacterSet.urlQueryAllowed
    allowed.remove(charactersIn: "&=+#?")
    return text.addingPercentEncoding(withAllowedCharacters: allowed) ?? text
  }
}
