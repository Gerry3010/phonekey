import AVFoundation
import PhoneKeyCore
import SwiftUI

/// Hands the pictures the webcam renders, cut, upright and unmirrored as they
/// are sent, to every preview on screen (§5 "Preview"). `show` runs on the
/// camera's queue; the layers display them without copying.
final class PreviewSink: @unchecked Sendable {
    private struct WeakLayer {
        weak var layer: AVSampleBufferDisplayLayer?
    }

    private let lock = NSLock()
    private var layers: [WeakLayer] = []
    private var format: CMVideoFormatDescription?

    func attach(_ layer: AVSampleBufferDisplayLayer) {
        lock.lock()
        layers.removeAll { $0.layer == nil || $0.layer === layer }
        layers.append(WeakLayer(layer: layer))
        lock.unlock()
    }

    func detach(_ layer: AVSampleBufferDisplayLayer) {
        lock.lock()
        layers.removeAll { $0.layer == nil || $0.layer === layer }
        lock.unlock()
    }

    /// Shows one picture at once in every attached layer.
    func show(_ buffer: CVPixelBuffer, time: CMTime) {
        lock.lock()
        let targets = layers.compactMap(\.layer)
        if !targets.isEmpty, format.map({ !CMVideoFormatDescriptionMatchesImageBuffer($0, imageBuffer: buffer) }) ?? true {
            var description: CMVideoFormatDescription?
            CMVideoFormatDescriptionCreateForImageBuffer(allocator: nil, imageBuffer: buffer,
                                                         formatDescriptionOut: &description)
            format = description
        }
        let format = format
        lock.unlock()
        guard !targets.isEmpty, let format else { return }

        var timing = CMSampleTimingInfo(duration: .invalid, presentationTimeStamp: time, decodeTimeStamp: .invalid)
        var sample: CMSampleBuffer?
        guard CMSampleBufferCreateReadyWithImageBuffer(
            allocator: nil, imageBuffer: buffer, formatDescription: format, sampleTiming: &timing, sampleBufferOut: &sample
        ) == noErr, let sample else { return }
        if let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: true),
           CFArrayGetCount(attachments) > 0 {
            let first = unsafeBitCast(CFArrayGetValueAtIndex(attachments, 0), to: CFMutableDictionary.self)
            CFDictionarySetValue(first, Unmanaged.passUnretained(kCMSampleAttachmentKey_DisplayImmediately).toOpaque(),
                                 Unmanaged.passUnretained(kCFBooleanTrue).toOpaque())
        }
        for layer in targets {
            if layer.status == .failed { layer.flush() }
            // A layer that falls behind skips pictures instead of piling them up.
            guard layer.isReadyForMoreMediaData else { continue }
            layer.enqueue(sample)
        }
    }

    /// The camera went off: the previews turn black.
    func clear() {
        lock.lock()
        let targets = layers.compactMap(\.layer)
        lock.unlock()
        DispatchQueue.main.async { targets.forEach { $0.flushAndRemoveImage() } }
    }
}

/// The layer that shows the pictures, turned by quarter turns so the picture
/// stands upright on the screen when the phone lies in landscape.
final class PreviewLayerView: UIView {
    let displayLayer = AVSampleBufferDisplayLayer()

    var quarterTurns = 0 {
        didSet { if quarterTurns != oldValue { setNeedsLayout() } }
    }

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .black
        clipsToBounds = true
        displayLayer.videoGravity = .resizeAspect
        layer.addSublayer(displayLayer)
        isAccessibilityElement = true
        accessibilityLabel = "Webcam preview"
        accessibilityTraits = .image
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not used")
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        let turned = quarterTurns % 2 != 0
        displayLayer.bounds = CGRect(origin: .zero, size: turned
            ? CGSize(width: bounds.height, height: bounds.width) : bounds.size)
        displayLayer.position = CGPoint(x: bounds.midX, y: bounds.midY)
        displayLayer.setAffineTransform(CGAffineTransform(rotationAngle: CGFloat(quarterTurns) * .pi / 2))
        CATransaction.commit()
    }
}

/// The live picture as the computer gets it (§5 "Preview").
struct CameraPreview: UIViewRepresentable {
    let sink: PreviewSink
    let quarterTurns: Int

    func makeCoordinator() -> PreviewSink { sink }

    func makeUIView(context: Context) -> PreviewLayerView {
        let view = PreviewLayerView()
        view.quarterTurns = quarterTurns
        sink.attach(view.displayLayer)
        return view
    }

    func updateUIView(_ view: PreviewLayerView, context: Context) {
        view.quarterTurns = quarterTurns
    }

    static func dismantleUIView(_ view: PreviewLayerView, coordinator: PreviewSink) {
        coordinator.detach(view.displayLayer)
    }
}

extension CameraPreview {
    /// 16:9, or 9:16 when the picture is turned a quarter.
    static func aspectRatio(quarterTurns: Int) -> CGFloat {
        quarterTurns % 2 == 0 ? 16.0 / 9.0 : 9.0 / 16.0
    }
}

/// Aims the camera and picks the one computers get unless they ask for another;
/// while the webcam streams, shows the stream and switches its camera.
struct WebcamPreviewView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        List {
            Section {
                CameraPreview(sink: model.previewSink, quarterTurns: model.previewQuarterTurns)
                    .aspectRatio(CameraPreview.aspectRatio(quarterTurns: model.previewQuarterTurns), contentMode: .fit)
                    .frame(maxWidth: .infinity, maxHeight: model.previewQuarterTurns % 2 == 0 ? nil : 360)
                    .overlay(placeholder)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.black)
            } footer: {
                Text(statusText)
            }

            Section {
                Picker("Camera", selection: cameraSelection) {
                    Text("Front").tag(CameraStreamRequest.Camera.front)
                    Text("Back").tag(CameraStreamRequest.Camera.back)
                }
                .pickerStyle(.segmented)
                .disabled(!canSwitch || model.switchingCamera)
            } header: {
                Text("Camera")
            } footer: {
                Text(cameraFooter)
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Webcam preview")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { model.setPreviewShown(true) }
        .onDisappear { model.setPreviewShown(false) }
    }

    /// Text over the black picture while nothing shows.
    @ViewBuilder private var placeholder: some View {
        if model.webcam == nil, model.cameraPreview == nil {
            VStack(spacing: 8) {
                Image(systemName: model.previewProblem == nil ? "camera" : "video.slash")
                    .font(.title2)
                Text(model.previewProblem == nil ? "Starting the camera…" : "No picture")
                    .font(.footnote)
            }
            .foregroundColor(Color(white: 0.6))
        }
    }

    private var currentCamera: CameraStreamRequest.Camera {
        model.webcam?.camera ?? model.cameraPreview?.camera ?? model.webcamCamera
    }

    private var cameraSelection: Binding<CameraStreamRequest.Camera> {
        Binding(get: { currentCamera }, set: { model.selectCamera($0) })
    }

    private var canSwitch: Bool {
        model.webcam?.canSwitch ?? model.cameraPreview?.canSwitch ?? true
    }

    private var statusText: String {
        if let webcam = model.webcam {
            let who = webcam.hostName ?? "the computer"
            return "Live: this is what \(who) gets, \(webcam.size.description) at \(webcam.fps) fps."
        }
        if let problem = model.previewProblem { return problem }
        return "Only on this iPhone; nothing is sent."
    }

    private var cameraFooter: String {
        var text = "Computers use this camera unless they ask for another one."
        if let webcam = model.webcam {
            text += webcam.canSwitch
                ? " Switching now changes the picture the computer gets."
                : " The other camera cannot deliver \(webcam.size.description) at this frame rate."
        }
        return text
    }
}
