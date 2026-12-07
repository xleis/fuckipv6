import SwiftUI

struct RootView: View {
    @StateObject private var controller = VPNController()

    var body: some View {
        NavigationStack {
            Form {
                Section("网络配置") {
                    TextField("网络名称", text: $controller.configuration.networkName)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("网络连接地址", text: $controller.configuration.coordinatorURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    Picker("DNS", selection: $controller.configuration.dnsServers) {
                        Text("自动").tag([String]())
                        Text("Cloudflare").tag(["1.1.1.1", "1.0.0.1"])
                        Text("Quad9").tag(["9.9.9.9", "149.112.112.112"])
                        if ![[], ["1.1.1.1", "1.0.0.1"], ["9.9.9.9", "149.112.112.112"]]
                            .contains(controller.configuration.dnsServers) {
                            Text("已保存的 DNS").tag(controller.configuration.dnsServers)
                        }
                    }
                }

                Section("操作") {
                    Button("保存配置") {
                        Task { await controller.saveConfiguration() }
                    }
                    Button("连接") {
                        Task { await controller.connect() }
                    }
                    .disabled(controller.isConnected || controller.isBusy)
                    Button("断开", role: .destructive) {
                        Task { await controller.disconnect() }
                    }
                    .disabled(!controller.isConnected && !controller.isBusy)
                }

                Section("VPN 状态") {
                    LabeledContent("连接状态", value: statusText)
                    if let message = controller.tunnelStatus?.message {
                        Text(message).font(.footnote).foregroundStyle(.secondary)
                    }
                    if let error = controller.errorMessage {
                        Text(error).font(.footnote).foregroundStyle(.red)
                    }
                    if let note = controller.preflightNote {
                        Text(note).font(.footnote).foregroundStyle(.secondary)
                    }
                }


            }
            .navigationTitle("fuckipv6")
            .task { await controller.refresh() }
            .refreshable { await controller.refresh() }
        }
    }

    private var statusText: String {
        switch controller.vpnStatus {
        case .invalid: return "未配置"
        case .disconnected: return "已断开"
        case .connecting: return "正在连接"
        case .connected: return "已连接"
        case .reasserting: return "正在重新连接"
        case .disconnecting: return "正在断开"
        @unknown default: return "无法读取连接状态"
        }
    }
}

#Preview {
    RootView()
}
