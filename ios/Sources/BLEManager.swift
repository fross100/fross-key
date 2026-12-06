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

    static let categoryID = "FROSSKEY_REQUEST"
    static let approveAction = "frosskey.approve"
    static let denyAction = "frosskey.deny"

    private var central: CBCentralManager!
    private var peripheral: CBPeripheral?
    private var reconnectScheduled = false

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
        central.scanForPeripherals(withServices: [Self.serviceUUID], options: nil)
        // Reconnect to a known peripheral if iOS still remembers it.
        for known in central.retrieveConnectedPeripherals(withServices: [Self.serviceUUID]) {
            connect(known)
        }
    }

    private func connect(_ target: CBPeripheral) {
        peripheral = target
        target.delegate = self
        central.connect(target, options: nil)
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
        if central.state == .poweredOn {
            start()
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
        connect(peripheral)
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        peripheral.discoverServices([Self.serviceUUID])
    }

    func centralManager(
        _ central: CBCentralManager,
        didFailToConnect peripheral: CBPeripheral,
        error: Error?
    ) {
        scheduleReconnect()
    }

    func centralManager(
        _ central: CBCentralManager,
        didDisconnectPeripheral peripheral: CBPeripheral,
        error: Error?
    ) {
        scheduleReconnect()
    }
}

extension BLEManager: CBPeripheralDelegate {
    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        for service in peripheral.services ?? [] where service.uuid == Self.serviceUUID {
            peripheral.discoverCharacteristics([Self.requestUUID], for: service)
        }
    }

    func peripheral(
        _ peripheral: CBPeripheral,
        didDiscoverCharacteristicsFor service: CBService,
        error: Error?
    ) {
        for characteristic in service.characteristics ?? [] where characteristic.uuid == Self.requestUUID {
            peripheral.setNotifyValue(true, for: characteristic)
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
