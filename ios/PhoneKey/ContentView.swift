import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ZStack {
            Group {
                if model.deskMode {
                    DeskView(hosts: model.hosts, server: model.server)
                } else {
                    MainView(hosts: model.hosts, server: model.server)
                }
            }
            if model.winking {
                Color.white.opacity(0.9).ignoresSafeArea().transition(.opacity)
            }
            if let webcam = model.webcam {
                // Below FIDO prompts, which appear above it as usual (§5).
                WebcamNotice(webcam: webcam) { model.stopWebcam(.stoppedOnPhone) }
                    .transition(.move(edge: .top).combined(with: .opacity))
            }
            FIDOPromptOverlay(prompts: model.fidoPrompts)
        }
        .animation(.easeInOut(duration: 0.25), value: model.winking)
        .animation(.easeInOut(duration: 0.25), value: model.webcam)
        .sheet(isPresented: $model.showPairing, onDismiss: { model.proposedInvite = nil }) {
            PairingView(hosts: model.hosts)
                .environmentObject(model)
        }
    }
}

private struct MainView: View {
    @EnvironmentObject private var model: AppModel
    @ObservedObject var hosts: HostStore
    let server: PhoneServer?

    var body: some View {
        NavigationView {
            List {
                if let error = model.startupError {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle")
                            .foregroundColor(.red)
                    }
                }
                if let server {
                    Section {
                        ServerStatusRow(server: server, hosts: hosts)
                    }
                }

                // Desk mode is how the phone is meant to sit on the desk, so it
                // comes first and big (also in the navigation bar).
                Section {
                    Button {
                        model.deskMode = true
                    } label: {
                        // Icon and text by hand: a Label in a list keeps room for
                        // its icon without drawing it, which pushes the text right.
                        HStack(spacing: 8) {
                            Image(systemName: "moon.fill")
                            Text("Start desk mode")
                        }
                        .font(.body.weight(.semibold))
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .tint(.blue)
                    .controlSize(.large)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                } footer: {
                    Text("Keeps the screen on at the lowest brightness so PhoneKey stays reachable. "
                        + "Turn on Guided Access (triple-click the Home button) so it stays in front. "
                        + (UIAccessibility.isGuidedAccessEnabled ? "Guided Access is on." : "Guided Access is off."))
                }

                Section {
                    ForEach(hosts.hosts) { host in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(host.name)
                            Text("Paired \(host.pairedAt.formatted(date: .abbreviated, time: .shortened))")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                    .onDelete { offsets in
                        offsets.map { hosts.hosts[$0] }.forEach(hosts.remove)
                    }
                    Button {
                        model.showPairing = true
                    } label: {
                        Label("Pair new computer", systemImage: "qrcode.viewfinder")
                    }
                } header: {
                    Text("Paired computers")
                } footer: {
                    if hosts.hosts.isEmpty {
                        Text("Run `phonekey pair` on the computer and scan the code it shows.")
                    }
                }

                Section {
                    NavigationLink {
                        CredentialsView(store: model.credentials)
                    } label: {
                        Label("Passkeys & security keys", systemImage: "key")
                    }
                    NavigationLink {
                        PinSettingsView()
                    } label: {
                        Label("Security key PIN", systemImage: "number")
                    }
                } footer: {
                    Text("Keys live in the Secure Enclave of this iPhone and are not synced or backed up. "
                        + "Keep a second way to sign in for every account.")
                }

                Section {
                    Toggle("Allow photos", isOn: $model.photosAllowed)
                } footer: {
                    Text("Paired computers may take photos with the back or front camera. "
                        + "You hear the shutter and see a notice on screen each time.")
                }

                Section {
                    Toggle("Allow webcam", isOn: $model.webcamAllowed)
                } footer: {
                    Text("Paired computers may use this iPhone as a webcam. While it streams, a notice "
                        + "names the computer and has a Stop button.")
                }

                Section {
                } footer: {
                    Text("PhoneKey \(AppInfo.current.versionDescription) · iOS \(UIDevice.current.systemVersion)")
                        .frame(maxWidth: .infinity)
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("PhoneKey")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        model.deskMode = true
                    } label: {
                        Image(systemName: "moon.fill")
                    }
                    .accessibilityLabel("Start desk mode")
                }
            }
        }
        .navigationViewStyle(.stack)
    }
}

struct ServerStatusRow: View {
    @ObservedObject var server: PhoneServer
    @ObservedObject var hosts: HostStore

    var body: some View {
        switch server.state {
        case .stopped:
            Label("Not listening", systemImage: "pause.circle")
                .foregroundColor(.secondary)
        case let .failed(message):
            Label("Listener failed: \(message)", systemImage: "exclamationmark.triangle")
                .foregroundColor(.red)
        case .listening:
            if server.connectedHosts.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Label("Ready, waiting for a computer", systemImage: "cable.connector")
                        .foregroundColor(.secondary)
                    if let contact = server.lastContact {
                        LastContactText(contact: contact, hosts: hosts)
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                }
            } else {
                Label("Connected: \(connectedNames)", systemImage: "checkmark.circle.fill")
                    .foregroundColor(.green)
            }
        }
    }

    private var connectedNames: String {
        Array(Set(server.connectedHosts)).map { hosts.name(for: $0) ?? "unknown" }.sorted().joined(separator: ", ")
    }
}

/// "Last contact: MacBook, 5 sec ago", counting up live.
struct LastContactText: View {
    let contact: PhoneServer.Contact
    @ObservedObject var hosts: HostStore

    var body: some View {
        Text("Last contact: \(hosts.name(for: contact.hostKey) ?? "unknown"), ")
            + Text(contact.date, style: .relative)
            + Text(" ago")
    }
}

struct ContentView_Previews: PreviewProvider {
    static var previews: some View {
        ContentView()
            .environmentObject(AppModel())
    }
}

/// While the webcam streams: which computer, which camera, and Stop (§5).
struct WebcamNotice: View {
    let webcam: AppModel.WebcamStream
    let stop: () -> Void

    var body: some View {
        VStack {
            HStack(spacing: 12) {
                Image(systemName: "video.fill")
                    .font(.title3)
                    .foregroundColor(.green)
                VStack(alignment: .leading, spacing: 2) {
                    Text(webcam.hostName.map { "Webcam on for \($0)" } ?? "Webcam on")
                        .font(.headline)
                        .lineLimit(1)
                        .minimumScaleFactor(0.7)
                    Text("\(webcam.camera == .front ? "Front" : "Back") camera · \(webcam.size.description) · \(webcam.fps) fps")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                Spacer(minLength: 8)
                Button("Stop", role: .destructive, action: stop)
                    .buttonStyle(.bordered)
            }
            .padding(14)
            .background(RoundedRectangle(cornerRadius: 16).fill(Color(.secondarySystemBackground)))
            .shadow(color: .black.opacity(0.25), radius: 8, y: 2)
            .padding(.horizontal, 12)
            Spacer()
        }
        .padding(.top, 8)
    }
}
