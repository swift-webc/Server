import Darwin
import Foundation

/// How a server watches its own capacity.
public struct ServerMonitoring: Sendable, Hashable {
    /// How often the engine emits a `ServerCapacitySample`; nil disables sampling.
    public let capacityInterval: Duration?

    /// Forward the system's memory-pressure notifications as they happen.
    public let memoryPressure: Bool

    public init(
        capacityInterval: Duration? = .seconds(15),
        memoryPressure: Bool = true
    ) {
        self.capacityInterval = capacityInterval
        self.memoryPressure = memoryPressure
    }

    public static let `default` = Self()

    public static let disabled = Self(
        capacityInterval: nil,
        memoryPressure: false
    )
}

/// One bounded quantity: its value at sampling time, the highest value since the
/// previous sample, and its limit when it has one.
public struct ServerGauge: Sendable, Hashable {
    public let current: Int
    public let peak: Int
    public let maximum: Int?

    public init(
        current: Int,
        peak: Int,
        maximum: Int?
    ) {
        self.current = current
        self.peak = max(
            peak,
            current
        )
        self.maximum = maximum
    }

    /// `peak / maximum`, 0...1, when there is a positive maximum.
    public var peakUtilization: Double? {
        guard let maximum,
              maximum > 0
        else {
            return nil
        }

        return Double(peak) / Double(maximum)
    }
}

public enum ServerMemoryPressureLevel: String, Sendable, Codable, Hashable, Comparable {
    case normal
    case warning
    case critical

    private var rank: Int {
        switch self {
        case .normal:
            return 0

        case .warning:
            return 1

        case .critical:
            return 2
        }
    }

    public static func < (
        lhs: Self,
        rhs: Self
    ) -> Bool {
        lhs.rank < rhs.rank
    }
}

/// The host's memory at sampling time.
public struct ServerSystemMemory: Sendable, Hashable {
    public let totalBytes: Int

    /// Free, inactive and purgeable memory: what can be handed out without swapping.
    public let availableBytes: Int

    public let pressure: ServerMemoryPressureLevel

    public init(
        totalBytes: Int,
        availableBytes: Int,
        pressure: ServerMemoryPressureLevel
    ) {
        self.totalBytes = totalBytes
        self.availableBytes = availableBytes
        self.pressure = pressure
    }

    /// Reads the host's memory; zeros and `.normal` when the kernel does not answer.
    public static func current() -> Self {
        var total: Int64 = 0
        var totalSize = MemoryLayout<Int64>.size

        if sysctlbyname(
            "hw.memsize",
            &total,
            &totalSize,
            nil,
            0
        ) != 0 {
            total = 0
        }

        var statistics = vm_statistics64_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<vm_statistics64_data_t>.size / MemoryLayout<integer_t>.size
        )

        let result = withUnsafeMutablePointer(
            to: &statistics
        ) {
            $0.withMemoryRebound(
                to: integer_t.self,
                capacity: Int(count)
            ) {
                host_statistics64(
                    mach_host_self(),
                    HOST_VM_INFO64,
                    $0,
                    &count
                )
            }
        }

        var available = 0

        if result == KERN_SUCCESS {
            let pageSize = Int(
                sysconf(
                    _SC_PAGESIZE
                )
            )

            let pages = Int(statistics.free_count)
                + Int(statistics.inactive_count)
                + Int(statistics.purgeable_count)

            available = pages * pageSize
        }

        return Self(
            totalBytes: Int(total),
            availableBytes: available,
            pressure: currentPressure()
        )
    }

    /// `kern.memorystatus_vm_pressure_level`: 1 normal, 2 warning, 4 critical.
    public static func currentPressure() -> ServerMemoryPressureLevel {
        var level: Int32 = 0
        var size = MemoryLayout<Int32>.size

        guard sysctlbyname(
            "kern.memorystatus_vm_pressure_level",
            &level,
            &size,
            nil,
            0
        ) == 0 else {
            return .normal
        }

        switch level {
        case 4:
            return .critical

        case 2:
            return .warning

        default:
            return .normal
        }
    }
}

/// This process's memory.
public struct ServerProcessMemory: Sendable, Hashable {
    /// Physical footprint: what the system charges this process with (what Activity
    /// Monitor shows as Memory).
    public let footprintBytes: Int

    /// Highest footprint since the process started.
    public let lifetimePeakBytes: Int

    public init(
        footprintBytes: Int,
        lifetimePeakBytes: Int
    ) {
        self.footprintBytes = footprintBytes
        self.lifetimePeakBytes = lifetimePeakBytes
    }

    /// Reads `TASK_VM_INFO`; zeros when the kernel does not answer.
    public static func current() -> Self {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size
        )

        let result = withUnsafeMutablePointer(
            to: &info
        ) {
            $0.withMemoryRebound(
                to: integer_t.self,
                capacity: Int(count)
            ) {
                task_info(
                    mach_task_self_,
                    task_flavor_t(TASK_VM_INFO),
                    $0,
                    &count
                )
            }
        }

        guard result == KERN_SUCCESS else {
            return Self(
                footprintBytes: 0,
                lifetimePeakBytes: 0
            )
        }

        return Self(
            footprintBytes: Int(info.phys_footprint),
            lifetimePeakBytes: Int(info.ledger_phys_footprint_peak)
        )
    }
}

/// A periodic reading of how close the server is to its limits.
public struct ServerCapacitySample: Sendable, Hashable {
    public let serviceName: String
    public let timestamp: Date

    /// Time covered by the peaks in this sample.
    public let interval: Duration

    /// Request content held in memory against `ServerLimits.maximumBufferedBytes`.
    public let buffer: ServerGauge

    /// Open connections against `maxConnections`.
    public let connections: ServerGauge

    /// Connections refused at `maxConnections` during the interval.
    public let refusedConnections: Int

    /// Most requests queued or running on one connection at sampling time.
    public let pendingOperations: Int

    public let process: ServerProcessMemory
    public let system: ServerSystemMemory
    public let uptime: Duration

    public init(
        serviceName: String,
        timestamp: Date,
        interval: Duration,
        buffer: ServerGauge,
        connections: ServerGauge,
        refusedConnections: Int,
        pendingOperations: Int,
        process: ServerProcessMemory,
        system: ServerSystemMemory,
        uptime: Duration
    ) {
        self.serviceName = serviceName
        self.timestamp = timestamp
        self.interval = interval
        self.buffer = buffer
        self.connections = connections
        self.refusedConnections = refusedConnections
        self.pendingOperations = pendingOperations
        self.process = process
        self.system = system
        self.uptime = uptime
    }
}

/// A memory-pressure change reported by the system, forwarded when it happens.
public struct ServerMemoryPressure: Sendable, Hashable {
    public let serviceName: String
    public let timestamp: Date
    public let level: ServerMemoryPressureLevel

    /// This process's footprint when the notification arrived.
    public let footprintBytes: Int

    public init(
        serviceName: String,
        timestamp: Date,
        level: ServerMemoryPressureLevel,
        footprintBytes: Int
    ) {
        self.serviceName = serviceName
        self.timestamp = timestamp
        self.level = level
        self.footprintBytes = footprintBytes
    }
}

enum ServerByteCount {
    /// `12.3 MiB`
    static func describe(
        _ bytes: Int
    ) -> String {
        let units = ["B", "KiB", "MiB", "GiB", "TiB"]

        var value = Double(
            max(0, bytes)
        )
        var unit = 0

        while value >= 1024,
              unit < units.count - 1 {
            value /= 1024
            unit += 1
        }

        return unit == 0
            ? "\(Int(value)) B"
            : String(format: "%.1f %@", value, units[unit])
    }
}
