// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import NetworkExtension
import SwiftUI

struct ContentView: View {
  @EnvironmentObject private var model: TunnelModel
  @State private var editing = false
  @State private var editingRules = false
  @State private var testDomain = "api.openai.com"
  @State private var testResult = ""

  var body: some View {
    NavigationStack {
      Form {
        Section {
          Toggle(isOn: Binding(get: { on }, set: { turn($0) })) {
            VStack(alignment: .leading, spacing: 2) {
              Text("Tunnel")
              Text(statusText).font(.footnote).foregroundStyle(.secondary)
            }
          }
          .disabled(model.busy || model.config.isEmpty || changing)
          if let problem = model.problem {
            Text(problem).font(.footnote).foregroundStyle(.red)
          }
        }

        if model.connected {
          Section("Exit") {
            if model.exits.count > 1 {
              Picker("In use", selection: Binding(get: { model.active }, set: { move(to: $0) })) {
                ForEach(model.exits, id: \.self) { Text($0).tag($0) }
              }
              .disabled(model.busy)
            } else {
              LabeledContent("In use", value: model.active)
            }
            LabeledContent("Sent", value: bytes(model.bytesUp))
            LabeledContent("Received", value: bytes(model.bytesDown))
            LabeledContent("延迟", value: latencyText)
            Text(model.diag).font(.caption2).foregroundStyle(.secondary)
          }
          if !model.lanes.isEmpty {
            Section("Lanes") {
              ForEach(model.lanes) { lane in
                Picker(
                  selection: Binding(get: { lane.exit }, set: { move(to: $0, lane: lane.name) })
                ) {
                  ForEach(choices(for: lane), id: \.self) { Text($0).tag($0) }
                } label: {
                  VStack(alignment: .leading, spacing: 2) {
                    Text(lane.name)
                    if lane.closed {
                      Text("Closed: its node has not answered")
                        .font(.footnote).foregroundStyle(.red)
                    }
                  }
                }
                .disabled(model.busy)
              }
            }
          }
        }

        Section {
          Button("Edit the configuration") { editing = true }
          Button("Paste a configuration") {
            if let text = UIPasteboard.general.string, !text.isEmpty {
              model.config = text
              model.save()
            }
          }
        } header: {
          Text("Configuration")
        } footer: {
          Text(
            "yamabiko's own configuration, for the adapter mode: tun-addr and no socks-listen. A change takes effect the next time the tunnel is turned on."
          )
        }

        Section("QX 增强内核 (45MB 守卫)") {
          LabeledContent("内存水位", value: model.qxMemSummary)
          Button("刷新内存与规则状态") {
            model.refreshQXStatus()
          }
          Toggle("按需 MITM HTTPS 解码", isOn: $model.qxMITMEnabled)
          if model.qxMITMEnabled {
            TextField("MITM 域名白名单 (逗号分隔)", text: $model.qxMITMHosts)
              .font(.footnote)
              .autocorrectionDisabled()
              .textInputAutocapitalization(.never)
            if !model.qxLastCAPEM.isEmpty {
              Button("复制 Root CA 证书 (PEM)") {
                UIPasteboard.general.string = model.qxLastCAPEM
              }
              ShareLink(item: model.qxLastCAPEM) {
                Text("导出 / 分享 Root CA 证书")
              }
            }
          }
          LabeledContent("已加载圈 X / Clash 规则", value: "\(model.qxRuleCount) 条")
          Button("编辑规则集 (.list)") { editingRules = true }
          HStack {
            TextField("测试域名分流与 Fake-IP", text: $testDomain)
              .font(.footnote)
              .autocorrectionDisabled()
              .textInputAutocapitalization(.never)
            Button("测试") {
              let res = model.testQXMatch(domain: testDomain)
              testResult = "策略: \(res.policy) | Fake-IP: \(res.fakeIP)"
            }
            .buttonStyle(.borderedProminent)
          }
          if !testResult.isEmpty {
            Text(testResult).font(.caption).foregroundStyle(.secondary)
          }
        }

        Section("日志") {
          Button("复制全部日志") {
            UIPasteboard.general.string = model.exportLog
          }
          ShareLink(item: model.exportLog) { Text("分享日志") }
          Text((model.appLog.suffix(30) + model.log.suffix(30)).joined(separator: "\n"))
            .font(.system(.caption2, design: .monospaced))
            .textSelection(.enabled)
        }

        Section {
          Text(model.version).font(.footnote).foregroundStyle(.secondary)
        }
      }
      .navigationTitle("山彦 · QX")
      .task { model.refreshQXStatus() }
      .sheet(isPresented: $editing) { editor }
      .sheet(isPresented: $editingRules) { ruleEditor }
    }
  }

  private var ruleEditor: some View {
    NavigationStack {
      TextEditor(text: $model.qxRuleText)
        .font(.system(.footnote, design: .monospaced))
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
        .padding(.horizontal, 8)
        .navigationTitle("圈 X / Clash 规则集")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
          ToolbarItem(placement: .confirmationAction) {
            Button("完成") {
              model.refreshQXStatus()
              editingRules = false
            }
          }
        }
    }
  }

  private var editor: some View {
    NavigationStack {
      TextEditor(text: $model.config)
        .font(.system(.footnote, design: .monospaced))
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
        .padding(.horizontal, 8)
        .navigationTitle("Configuration")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
          ToolbarItem(placement: .confirmationAction) {
            Button("Done") {
              model.save()
              editing = false
            }
          }
        }
    }
  }

  private var on: Bool {
    switch model.status {
    case .connected, .connecting, .reasserting: return true
    default: return false
    }
  }

  private var changing: Bool {
    model.status == .connecting || model.status == .disconnecting
  }

  private var statusText: LocalizedStringKey {
    switch model.status {
    case .connected: return "On"
    case .connecting: return "Reaching the exit …"
    case .reasserting: return "Coming back …"
    case .disconnecting: return "Stopping …"
    default: return "Off"
    }
  }

  private func turn(_ on: Bool) {
    if on {
      Task { await model.connect() }
    } else {
      model.disconnect()
    }
  }

  private func move(to exit: String, lane: String? = nil) {
    Task { await model.move(to: exit, lane: lane) }
  }

  /// The nodes a lane can be set to: the configuration's, and the one it is
  /// set to even when the configuration no longer has it.
  private func choices(for lane: Lane) -> [String] {
    model.exits.contains(lane.exit) ? model.exits : model.exits + [lane.exit]
  }

  private var latencyText: String {
    guard let rtt = model.rttMs else { return "--" }
    var text = "\(Int(rtt.rounded())) ms"
    if let loss = model.lossPct, loss > 0 {
      text += String(format: " · 丢包 %.1f%%", loss)
    }
    return text
  }

  private func bytes(_ n: Int64) -> String {
    ByteCountFormatter.string(fromByteCount: n, countStyle: .binary)
  }
}
