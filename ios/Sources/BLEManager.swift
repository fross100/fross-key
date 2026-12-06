import CoreBluetooth
import Foundation
import UserNotifications

/// A request pushed over BLE. Same fields as `GET /pending`, so one model decodes
/// both the BLE payload and the HTTP response.
struct BLERequest: Decodable {
    let code: String
    let cmd: String
    let service: String
    let user: String
    let host: String
    let url: String
    let expires: Int
}

/// Central side of the FrossKey BLE link.
///
/// `bluetooth-central` background mode + a restore identifier let iOS wake this app
/// when the PC notifies the request characteristic, even after the app was suspended.
/// BLE only carries the notification — the approval still goes over HTTPS.
final class BLEManager: NSObject {
    static let serviceUUID = CBUUID(string: "F0E5B1C0-7A1E-4C4D-9B0F-2B7C8A5E0001")
    static let requestUUID = CBUUID(string: "F0E5B1C0-7A1E-4C4D-9B0F-2B7C8A5E0002")

    /// Called on the main queue whenever the PC pushes a request.
    var onRequest: ((BLERequest) -> Void)?
    /// Human-readable link state, shown in the app so failures are visible.
    var onStatus: ((String) -> Void)?

    private func status(_ text: String) {
        onStatus?(text)
    }

    static let categoryID = "FROSSKEY_REQUEST"
    static let approveAction = "frosskey.approve"
    static let denyAction = "frosskey.deny"

    private var central: CBCentralManager!
    private var peripheral: CBPeripheral?
    private var reconnectScheduled = false
    private var connectTimeout: DispatchWorkItem?

    override init() {
        super.init()
        let approve = UNNotificationAction(
            identifier: Self.approveAction,
            title: "Approve",
            options: [.foreground]
        )
        let deny = UNNotificationAction(
            identifier: Self.denyAction,
            title: "Deny",
            options: []
        )
        UNUserNotificationCenter.current().setNotificationCategories([
            UNNotificationCategory(
                identifier: Self.categoryID,
                actions: [approve, deny],
                intentIdentifiers: [],
                options: []
            )
        ])

        central = CBCentralManager(
            delegate: self,
            queue: .main,
            options: [CBCentralManagerOptionRestoreIdentifierKey: "net.frosskey.central"]
        )
    }

    func start() {
        guard central.state == .poweredOn else { return }

        // A peripheral iOS already believes is connected cannot be re-connected: the
        // system holds a stale handle and `connect` silently does nothing. Drop those
        // first, then always connect from a fresh scan.
        let stale = central.retrieveConnectedPeripherals(withServices: [Self.serviceUUID])
        for known in stale {
            status("dropping stale connection")
            central.cancelPeripheralConnection(known)
        }

        central.scanForPeripherals(withServices: [Self.serviceUUID], options: nil)
    }

    private func connect(_ target: CBPeripheral) {
        if target.state == .connected {
            // Already linked: skip the handshake and go straight to discovery.
            peripheral = target
            target.delegate = self
            target.discoverServices([Self.serviceUUID])
            return
        }

        peripheral = target
        target.delegate = self
        central.connect(target, options: nil)

        // iOS can leave a connection pending indefinitely. If nothing arrives, cancel
        // and retry — that is what makes the system re-issue the link-layer connect.
        connectTimeout?.cancel()
        let work = DispatchWorkItem { [weak self, weak target] in
            guard let self, let target, target.state != .connected else { return }
            self.status("connect timed out, retrying")
            self.central.cancelPeripheralConnection(target)
            self.scheduleReconnect()
        }
        connectTimeout = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 6, execute: work)
    }

    private func scheduleReconnect() {
        guard !reconnectScheduled else { return }
        reconnectScheduled = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
            self?.reconnectScheduled = false
            self?.start()
        }
    }
}

extension BLEManager: CBCentralManagerDelegate {
    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        switch central.state {
        case .poweredOn:
            status("scanning for FrossKey")
            start()
        case .unauthorized:
            status("Bluetooth permission denied")
        case .poweredOff:
            status("Bluetooth is off")
        case .unsupported:
            status("Bluetooth unsupported")
        default:
            status("Bluetooth state \(central.state.rawValue)")
        }
    }

    /// iOS restores a connected peripheral after relaunching us in the background.
    func centralManager(_ central: CBCentralManager, willRestoreState dict: [String: Any]) {
        guard let restored = dict[CBCentralManagerRestoredStatePeripheralsKey] as? [CBPeripheral],
              let first = restored.first
        else { return }
        connect(first)
    }

    func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        central.stopScan()
        status("found \(peripheral.name ?? "unnamed"), connecting")
        connect(peripheral)
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        connectTimeout?.cancel()
        status("connected, discovering services")
        peripheral.discoverServices([Self.serviceUUID])
    }

    func centralManager(
        _ central: CBCentralManager,
        didFailToConnect peripheral: CBPeripheral,
        error: Error?
    ) {
        status("connect failed: \(error?.localizedDescription ?? "unknown")")
        scheduleReconnect()
    }

    func centralManager(
        _ central: CBCentralManager,
        didDisconnectPeripheral peripheral: CBPeripheral,
        error: Error?
    ) {
        status("disconnected, retrying")
        scheduleReconnect()
    }
}

extension BLEManager: CBPeripheralDelegate {
    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        let found = (peripheral.services ?? []).filter { $0.uuid == Self.serviceUUID }
        if found.isEmpty {
            status("service not found on peripheral")
        }
        for service in found {
            peripheral.discoverCharacteristics([Self.requestUUID], for: service)
        }
    }

    func peripheral(
        _ peripheral: CBPeripheral,
        didDiscoverCharacteristicsFor service: CBService,
        error: Error?
    ) {
        let request = (service.characteristics ?? []).filter { $0.uuid == Self.requestUUID }
        if request.isEmpty {
            status("request characteristic missing")
        }
        for characteristic in request {
            peripheral.setNotifyValue(true, for: characteristic)
        }
    }

    func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateNotificationStateFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        if let error {
            status("subscribe failed: \(error.localizedDescription)")
        } else {
            status(characteristic.isNotifying ? "listening for requests" : "not subscribed")
        }
    }

    func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateValueFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        guard characteristic.uuid == Self.requestUUID,
              let data = characteristic.value,
              let request = try? JSONDecoder().decode(BLERequest.self, from: data)
        else { return }

        notifyUser(about: request)
        onRequest?(request)
    }

    /// Local notification: works while the app is suspended; tapping it opens the
    /// request in the app (see AppDelegate).
    private func notifyUser(about request: BLERequest) {
        let content = UNMutableNotificationContent()
        content.title = "FrossKey"
        content.body = "\(request.service): \(request.cmd)"
        content.sound = .default
        content.categoryIdentifier = Self.categoryID
        content.userInfo = ["url": request.url, "code": request.code]

        let notification = UNNotificationRequest(
            identifier: request.code,
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(notification)
    }
}
