import Foundation
import Libbox
import Library
import Perception
import SwiftUI

@MainActor
public struct NewProfileView: View {
    @EnvironmentModel private var environments: ExtensionEnvironments
    @Environment(\.dismiss) private var dismiss
    @StateModel private var viewModel: NewProfileViewModel
    private var onSuccess: ((Profile) async -> Void)?

    public struct ImportRequest: Codable, Hashable, Identifiable {
        public var id: String {
            url
        }

        public let name: String
        public let url: String
    }

    public struct LocalImportRequest: Hashable, Identifiable {
        public var id: String {
            fileURL.absoluteString
        }

        public let name: String
        public let fileURL: URL

        public init(name: String, fileURL: URL) {
            self.name = name
            self.fileURL = fileURL
        }
    }

    public init(
        _ importRequest: ImportRequest? = nil,
        localImportRequest: LocalImportRequest? = nil,
        onSuccess: ((Profile) async -> Void)? = nil
    ) {
        _viewModel = StateModel(wrappedValue: NewProfileViewModel(importRequest: importRequest, localImportRequest: localImportRequest))
        self.onSuccess = onSuccess
    }

    public var body: some View {
        WithPerceptionTracking {
            #if os(macOS)
                macOSBody
            #else
                iOSBody
            #endif
        }
    }

    private static var profileTypeOptions: [FormPickerOption<ProfileType>] {
        var options = [FormPickerOption(ProfileType.local, String(localized: "Local"))]
        #if !os(tvOS)
            options.append(FormPickerOption(ProfileType.icloud, String(localized: "iCloud")))
        #endif
        options.append(FormPickerOption(ProfileType.remote, String(localized: "Remote")))
        return options
    }

    private static var fileImportOptions: [FormPickerOption<Bool>] {
        [
            FormPickerOption(false, String(localized: "Create New")),
            FormPickerOption(true, String(localized: "Import")),
        ]
    }

    private var ownsDismiss: Bool {
        #if os(tvOS)
            onSuccess == nil
        #else
            true
        #endif
    }

    private var formContent: some View {
        return FormView {
            Section {
                FormItem(String(localized: "Name")) {
                    TextField("Name", text: $viewModel.profileName, prompt: Text("Required"))
                        .multilineTextAlignment(.trailing)
                }
                FormPicker(String(localized: "Type"), options: Self.profileTypeOptions, selection: $viewModel.profileType)
                if viewModel.profileType == .local {
                    FormPicker(String(localized: "File"), options: Self.fileImportOptions, selection: $viewModel.fileImport)
                    #if os(tvOS)
                        .disabled(true)
                    #endif
                    #if os(iOS)
                    if !viewModel.fileImport {
                        Toggle("代理节点与策略", isOn: $viewModel.chainEnabled)
                        if viewModel.chainEnabled {
                            Toggle("从节点链接导入", isOn: $viewModel.useLinks)
                            if viewModel.useLinks {
                                Picker("使用方式", selection: $viewModel.linkMode) {
                                    Text("顺序串联").tag(0)
                                    Text("手动选择").tag(1)
                                    Text("测速优选").tag(2)
                                }
                                Text("每行一个 SS、VLESS、VMess 或 Trojan 链接，也可粘贴整段 Base64。服务器须填 IP。SS 不支持插件，其他三种协议仅支持 TLS 下的 TCP 或 WebSocket，证书域名请填 SNI。")
                                    .font(.footnote)
                                TextEditor(text: $viewModel.nodeLinks)
                                    .autocapitalization(.none)
                                    .disableAutocorrection(true)
                                    .frame(minHeight: 110)
                                    .accessibilityLabel("节点链接，含密码")
                                    .privacySensitive()
                                if viewModel.linkMode == 0 {
                                    Text("按行从入口到出口串联，支持 1–8 跳。")
                                } else {
                                    Text("最多 256 个节点，按导入顺序编号，完全相同的节点只保留一个。")
                                    if viewModel.linkMode == 2 {
                                        Text("启用后核心通过节点访问 www.gstatic.com/generate_204，间隔 5 分钟，容差 50 毫秒。HTTPS 耗时无法代表游戏 UDP 延迟。")
                                    }
                                }
                            } else {
                                Text("两端均需支持 AES-128-GCM 和 UDP。请填写 IP 地址。此模式不提供派网专线认证。")
                                    .font(.footnote)
                                TextField("入口 IP", text: $viewModel.entryHost)
                                TextField("入口端口", text: $viewModel.entryPort).keyboardType(.numberPad)
                                SecureField("入口密码", text: $viewModel.entrySecret)
                                TextField("落地 IP", text: $viewModel.exitHost)
                                TextField("落地端口", text: $viewModel.exitPort).keyboardType(.numberPad)
                                SecureField("落地密码", text: $viewModel.exitSecret)
                            }
                            DisclosureGroup("自定义分流规则") {
                                Text("每行填写 类型,条件,动作。DNS 优先接管，随后按行匹配，再判断局域网，未命中走所选策略。")
                                Text("DOMAIN-SUFFIX,example.org,REJECT\nDST-PORT,443,CHAIN\nNETWORK,udp,CHAIN")
                                    .font(.footnote)
                                Text("支持 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、NETWORK、PROTOCOL、PORT-RANGE、SRC-PORT-RANGE、DST-PORT、SRC-PORT、IP-CIDR、IP-CIDR6 和 SRC-IP-CIDR。")
                                Text("DIRECT 直连，ENTRY 仅走串联入口，CHAIN 所选策略，REJECT 拒绝，REJECT-DROP 丢弃。")
                                TextEditor(text: $viewModel.chainRules)
                                    .autocapitalization(.none)
                                    .disableAutocorrection(true)
                                    .font(.system(.footnote, design: .monospaced))
                                    .frame(minHeight: 140)
                                    .accessibilityLabel("分流规则文本")
                            }
                            Toggle("局域网直连", isOn: $viewModel.directLAN)
                            Toggle("使用 DoT（默认 DoH）", isOn: $viewModel.dot)
                            Toggle("Fake-IP 虚拟地址", isOn: $viewModel.fakeIP)
                            if viewModel.fakeIP {
                                Text("A 和 AAAA 查询返回虚拟地址。局域网域名发现、依赖真实 IP 的规则或游戏可能受影响。其他查询仍走所选加密 DNS。")
                                    .font(.footnote)
                            }
                            Text("密码将保存在本地配置文件中，分享配置前请删除密码。").font(.footnote)
                        }
                    }
                    #endif
                    Group {
                        if viewModel.fileImport {
                            HStack {
                                Text("File Path")
                                Spacer()
                                Spacer()
                                if let fileURL = viewModel.fileURL {
                                    Button(fileURL.fileName) {
                                        viewModel.pickerPresented = true
                                    }
                                } else {
                                    Button("Choose") {
                                        viewModel.pickerPresented = true
                                    }
                                }
                            }
                        }
                    }
                } else if viewModel.profileType == .icloud {
                    FormItem(String(localized: "Path")) {
                        TextField("Path", text: $viewModel.remotePath, prompt: Text("Required"))
                            .multilineTextAlignment(.trailing)
                    }
                } else if viewModel.profileType == .remote {
                    FormItem(String(localized: "URL")) {
                        TextField("URL", text: $viewModel.remotePath, prompt: Text("Required"))
                            .multilineTextAlignment(.trailing)
                        #if !os(macOS)
                            .keyboardType(.URL)
                        #endif
                    }
                    Toggle("Auto Update", isOn: $viewModel.autoUpdate)
                    FormItem(String(localized: "Auto Update Interval")) {
                        TextField("Auto Update Interval", text: $viewModel.autoUpdateInterval.stringBinding(defaultValue: 60), prompt: Text("In Minutes"))
                            .multilineTextAlignment(.trailing)
                        #if !os(macOS)
                            .keyboardType(.numberPad)
                        #endif
                    }
                }
            } footer: {
                if viewModel.profileType == .icloud {
                    let fileName = viewModel.remotePath.isEmpty ? String(localized: "FileName") : viewModel.remotePath
                    Text("File will be located at iCloud Drive/sing-box/\(fileName)")
                }
            }
            #if os(iOS) || os(tvOS)
                Section {
                    if !viewModel.isSaving {
                        FormButton {
                            viewModel.isSaving = true
                            Task {
                                await viewModel.createProfile(
                                    environments: environments,
                                    dismiss: ownsDismiss ? dismiss : nil,
                                    onSuccess: onSuccess
                                )
                            }
                        } label: {
                            Label("Create", systemImage: "doc.fill.badge.plus")
                        }
                    } else {
                        ProgressView()
                    }
                }
            #endif
        }
    }

    #if os(macOS)
        private var macOSBody: some View {
            return VStack(alignment: .leading, spacing: 0) {
                Text(viewModel.isImport ? "Import Profile" : "New Profile")
                    .font(.headline)
                    .padding(.horizontal, 20)
                    .padding(.top, 20)
                    .padding(.bottom, 12)

                formContent
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if viewModel.isSaving {
                        ProgressView()
                    } else {
                        Button("Create") {
                            viewModel.isSaving = true
                            Task {
                                await viewModel.createProfile(
                                    environments: environments,
                                    dismiss: dismiss,
                                    onSuccess: onSuccess
                                )
                            }
                        }
                    }
                }
            }
            .disabled(viewModel.isSaving)
            .alert($viewModel.alert)
            .fileImporter(
                isPresented: $viewModel.pickerPresented,
                allowedContentTypes: [.json],
                allowsMultipleSelection: false
            ) { result in
                do {
                    let urls = try result.get()
                    if !urls.isEmpty {
                        viewModel.fileURL = urls[0]
                    }
                } catch {
                    viewModel.alert = AlertState(action: "read imported profile file", error: error)
                    return
                }
            }
        }
    #else
        private var iOSBody: some View {
            return formContent
                .navigationTitle("New Profile")
                .disabled(viewModel.isSaving)
                .alert($viewModel.alert)
                .onChangeCompat(of: viewModel.createSucceeded) { newValue in
                    if newValue, ownsDismiss {
                        dismiss()
                    }
                }
            #if os(iOS)
                .fileImporter(
                    isPresented: $viewModel.pickerPresented,
                    allowedContentTypes: [.json],
                    allowsMultipleSelection: false
                ) { result in
                    do {
                        let urls = try result.get()
                        if !urls.isEmpty {
                            viewModel.fileURL = urls[0]
                        }
                    } catch {
                        viewModel.alert = AlertState(action: "read imported profile file", error: error)
                        return
                    }
                }
            #endif
        }
    #endif
}
