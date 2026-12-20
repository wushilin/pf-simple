import CoreLocation

/// Keeps the app running in the background, by following the location: iOS
/// suspends other apps within seconds of leaving the screen. The location
/// itself is thrown away. It costs some battery, and iOS shows its location
/// mark while it runs.
@MainActor
final class BackgroundKeeper: NSObject, ObservableObject, CLLocationManagerDelegate {
    @Published private(set) var permission: CLAuthorizationStatus
    private let manager = CLLocationManager()
    private var wanted = false

    override init() {
        permission = manager.authorizationStatus
        super.init()
        manager.delegate = self
        // Coarser settings, or a distance filter, let iOS suspend the app
        // all the same.
        manager.desiredAccuracy = kCLLocationAccuracyHundredMeters
        manager.distanceFilter = kCLDistanceFilterNone
        manager.pausesLocationUpdatesAutomatically = false
        manager.showsBackgroundLocationIndicator = true
    }

    func set(_ on: Bool) {
        wanted = on
        apply()
    }

    private func apply() {
        guard wanted else {
            manager.stopUpdatingLocation()
            manager.stopMonitoringSignificantLocationChanges()
            return
        }
        switch permission {
        case .notDetermined:
            manager.requestWhenInUseAuthorization()
        case .authorizedWhenInUse, .authorizedAlways:
            // With "Always", moving some distance starts the app again if
            // iOS ended it.
            if permission == .authorizedWhenInUse { manager.requestAlwaysAuthorization() }
            manager.allowsBackgroundLocationUpdates = true
            manager.startUpdatingLocation()
            if permission == .authorizedAlways { manager.startMonitoringSignificantLocationChanges() }
        default:
            break
        }
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let status = manager.authorizationStatus
        Task { @MainActor in
            guard status != self.permission else { return }
            self.permission = status
            self.apply()
        }
    }

    nonisolated func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {}
    nonisolated func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {}
}
